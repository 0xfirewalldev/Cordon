import crypto from 'node:crypto';
import { isIP } from 'node:net';
import type { Actor } from '@scope-guard/audit';
import type { EngagementRole } from '@scope-guard/db';
import { getRuntime, type ScopeGuardRuntime } from './runtime';

const SESSION_COOKIE_NAME = 'sg_session';
const TOKEN_PREFIX = 'sg1';
const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_SESSION_LIFETIME_MS = 24 * 60 * 60 * 1000;
const MAX_CLOCK_SKEW_MS = 5_000;
const AUTH_RATE_WINDOW_MS = 60_000;
const AUTH_MAX_FAILURES_PER_WINDOW = 30;
const MAX_TRACKED_CLIENT_KEYS = 10_000;
/**
 * Bucket for requests whose client address cannot be established in
 * development, so local runs and tests still throttle something. Production
 * never uses it: such a request is refused instead.
 */
const DEV_CLIENT_KEY = 'development';

/** Failed attempts by one client in the current rate-limit window. */
type FailureBucket = { count: number; windowStart: number };

export interface SessionPayload {
  jti: string;
  sub: string;
  kind: Actor['kind'];
  iat: number;
  authTime: number;
  exp: number;
}

const globalForAuth = globalThis as unknown as {
  __scopeGuardAuthSecret?: Buffer;
  __scopeGuardAuthFailures?: Map<string, FailureBucket>;
};

function getAuthSecret(): Buffer {
  const configured = process.env.SCOPE_GUARD_AUTH_SECRET;
  if (configured && configured.length >= 16) {
    return Buffer.from(configured, 'utf8');
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error(
      'SCOPE_GUARD_AUTH_SECRET (min 16 chars) must be set in production'
    );
  }
  if (!globalForAuth.__scopeGuardAuthSecret) {
    globalForAuth.__scopeGuardAuthSecret = crypto.randomBytes(32);
  }
  return globalForAuth.__scopeGuardAuthSecret;
}

function getFailureMap(): Map<string, FailureBucket> {
  if (!globalForAuth.__scopeGuardAuthFailures) {
    globalForAuth.__scopeGuardAuthFailures = new Map();
  }
  return globalForAuth.__scopeGuardAuthFailures;
}

/**
 * How many reverse proxies in front of this app append to X-Forwarded-For.
 * Unset, malformed, or 0 means the header is not trusted at all, because any
 * client can send it; a count longer than the header's chain never matches, so
 * that request falls back to the shared bucket.
 */
function trustedProxyHops(): number {
  const hops = Number(process.env.SCOPE_GUARD_TRUSTED_PROXY_HOPS ?? 0);
  return Number.isInteger(hops) && hops > 0 ? hops : 0;
}

/**
 * The client identity used for throttling, or null when no trustworthy address
 * can be established.
 *
 * X-Forwarded-For is only read when `trustedHops` says how many proxies append
 * to it, and then only the entry written by the outermost trusted proxy
 * (counted from the right) is used. Anything a client prepends is ignored, so a
 * caller cannot choose its own bucket. A missing, malformed, or too-short chain
 * yields null rather than an invented address.
 */
function getClientKey(req: Request, trustedHops: number): string | null {
  if (trustedHops === 0) return null;
  const chain = (req.headers.get('x-forwarded-for') ?? '').split(',');
  const client = chain[chain.length - trustedHops]?.trim();
  return client !== undefined && isIP(client) !== 0 ? client : null;
}

/**
 * The live bucket for `clientKey`, or undefined when it is absent or its window
 * has passed. A hit is re-inserted, so map order stays recency order and the
 * eviction in `recordAuthFailure` drops the least recently seen clients first.
 */
function liveBucket(clientKey: string, now: number): FailureBucket | undefined {
  const map = getFailureMap();
  const bucket = map.get(clientKey);
  if (bucket === undefined) return undefined;
  map.delete(clientKey);
  if (now - bucket.windowStart >= AUTH_RATE_WINDOW_MS) return undefined;
  map.set(clientKey, bucket);
  return bucket;
}

function isAuthRateLimited(clientKey: string): boolean {
  const bucket = liveBucket(clientKey, Date.now());
  return bucket !== undefined && bucket.count >= AUTH_MAX_FAILURES_PER_WINDOW;
}

function recordAuthFailure(clientKey: string): void {
  const now = Date.now();
  const map = getFailureMap();
  const bucket = liveBucket(clientKey, now);
  if (bucket !== undefined) {
    // Cannot exceed the limit: a throttled client is rejected before this runs.
    bucket.count += 1;
    return;
  }
  map.set(clientKey, { count: 1, windowStart: now });
  // Bound memory: drop the least recently seen clients once the map is full.
  for (const key of map.keys()) {
    if (map.size <= MAX_TRACKED_CLIENT_KEYS) return;
    map.delete(key);
  }
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): Buffer {
  return Buffer.from(input, 'base64url');
}

function signHmac(data: string, secret: Buffer): Buffer {
  return crypto.createHmac('sha256', secret).update(data).digest();
}

export function signSessionToken(
  actor: Actor,
  ttlMs = DEFAULT_SESSION_TTL_MS,
  authTime?: number
): string {
  const now = Date.now();
  const effectiveAuthTime = authTime ?? now;
  const maxExp = effectiveAuthTime + MAX_SESSION_LIFETIME_MS;
  const exp = Math.min(now + ttlMs, maxExp);
  const payload: SessionPayload = {
    jti: crypto.randomUUID(),
    sub: actor.id,
    kind: actor.kind,
    iat: now,
    authTime: effectiveAuthTime,
    exp,
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const body = `${TOKEN_PREFIX}.${encodedPayload}`;
  const sig = base64UrlEncode(signHmac(body, getAuthSecret()));
  return `${body}.${sig}`;
}

export function verifySessionTokenDetailed(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
    return null;
  }
  const encodedPayload = parts[1]!;
  const encodedSig = parts[2]!;
  if (!encodedPayload || !encodedSig) {
    return null;
  }

  let secret: Buffer;
  try {
    secret = getAuthSecret();
  } catch {
    return null;
  }

  const expectedSig = signHmac(`${TOKEN_PREFIX}.${encodedPayload}`, secret);
  let actualSig: Buffer;
  try {
    actualSig = base64UrlDecode(encodedSig);
  } catch {
    return null;
  }

  if (
    actualSig.length !== expectedSig.length ||
    !crypto.timingSafeEqual(actualSig, expectedSig)
  ) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      base64UrlDecode(encodedPayload).toString('utf8')
    ) as Partial<SessionPayload>;
    const now = Date.now();
    if (
      typeof parsed.jti !== 'string' ||
      parsed.jti.length === 0 ||
      typeof parsed.sub !== 'string' ||
      parsed.sub.length === 0 ||
      (parsed.kind !== 'user' &&
        parsed.kind !== 'service' &&
        parsed.kind !== 'system') ||
      typeof parsed.iat !== 'number' ||
      !Number.isFinite(parsed.iat) ||
      parsed.iat > now + MAX_CLOCK_SKEW_MS ||
      typeof parsed.authTime !== 'number' ||
      !Number.isFinite(parsed.authTime) ||
      parsed.authTime > parsed.iat + MAX_CLOCK_SKEW_MS ||
      parsed.authTime + MAX_SESSION_LIFETIME_MS <= now ||
      typeof parsed.exp !== 'number' ||
      !Number.isFinite(parsed.exp) ||
      parsed.exp <= now ||
      parsed.exp <= parsed.iat
    ) {
      return null;
    }

    try {
      const rt = getRuntime();
      if (rt.revokedSessions.isRevoked(parsed.jti)) {
        return null;
      }
    } catch {
      // fail closed if runtime is unavailable in production
      if (process.env.NODE_ENV === 'production') {
        return null;
      }
    }

    return parsed as SessionPayload;
  } catch {
    return null;
  }
}

export function verifySessionToken(token: string): Actor | null {
  const payload = verifySessionTokenDetailed(token);
  return payload ? { kind: payload.kind, id: payload.sub } : null;
}

function matchConfiguredToken(token: string): Actor | null {
  const raw = process.env.SCOPE_GUARD_TOKENS;
  if (!raw) return null;

  let entries: Record<string, unknown>;
  try {
    entries = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return null;
  }

  const tokenBuf = Buffer.from(token, 'utf8');
  for (const [configuredToken, value] of Object.entries(entries)) {
    const cfgBuf = Buffer.from(configuredToken, 'utf8');
    if (
      tokenBuf.length === cfgBuf.length &&
      crypto.timingSafeEqual(tokenBuf, cfgBuf)
    ) {
      if (
        value &&
        typeof value === 'object' &&
        typeof (value as { id?: unknown }).id === 'string'
      ) {
        const v = value as { id: string; kind?: string };
        const kind = v.kind === 'service' ? 'service' : 'user';
        return { kind, id: v.id };
      }
    }
  }
  return null;
}

export function parseCookies(cookieHeader: string | null): {
  cookies: Map<string, string>;
  malformed: boolean;
  duplicateSession: boolean;
} {
  const cookies = new Map<string, string>();
  let malformed = false;
  let duplicateSession = false;
  if (!cookieHeader) {
    return { cookies, malformed, duplicateSession };
  }
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!name) continue;
    if (name === SESSION_COOKIE_NAME && cookies.has(name)) {
      duplicateSession = true;
    }
    try {
      cookies.set(name, decodeURIComponent(rawVal));
    } catch {
      malformed = true;
    }
  }
  return { cookies, malformed, duplicateSession };
}

export type AuthResult =
  | {
      readonly ok: true;
      readonly actor: Actor;
      readonly authMethod: 'bearer' | 'cookie';
      readonly sessionPayload?: SessionPayload;
    }
  | {
      readonly ok: false;
      readonly status: 401 | 429 | 503;
      readonly error: string;
    };

export function authenticateRequest(req: Request): AuthResult {
  const resolvedClientKey = getClientKey(req, trustedProxyHops());
  // Same contract as the auth secret and the host allowlist: production needs a
  // usable proxy count and an address on every request. The fallback is a single
  // shared budget, where 30 wrong tokens would lock every valid login out.
  if (resolvedClientKey === null && process.env.NODE_ENV === 'production') {
    return {
      ok: false,
      status: 503,
      error:
        'Cannot determine the client address in production (check SCOPE_GUARD_TRUSTED_PROXY_HOPS and X-Forwarded-For)',
    };
  }
  const clientKey = resolvedClientKey ?? DEV_CLIENT_KEY;
  const authHeader = req.headers.get('authorization');
  const cookieHeader = req.headers.get('cookie');

  // One budget per client, spent before any credential is inspected, so the
  // token path and the cookie path are guarded alike. Requests with no
  // credential at all are not counted: there is nothing for them to forge.
  if (
    (authHeader !== null || cookieHeader !== null) &&
    isAuthRateLimited(clientKey)
  ) {
    return {
      ok: false,
      status: 429,
      error: 'Too many authentication attempts',
    };
  }

  if (authHeader) {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      const token = match[1].trim();
      const configuredActor = matchConfiguredToken(token);
      if (configuredActor) {
        return { ok: true, actor: configuredActor, authMethod: 'bearer' };
      }
      const sessionPayload = verifySessionTokenDetailed(token);
      if (sessionPayload) {
        return {
          ok: true,
          actor: { kind: sessionPayload.kind, id: sessionPayload.sub },
          authMethod: 'bearer',
          sessionPayload,
        };
      }
    }
    recordAuthFailure(clientKey);
    return { ok: false, status: 401, error: 'Invalid authentication token' };
  }

  const { cookies, malformed, duplicateSession } = parseCookies(cookieHeader);
  if (malformed || duplicateSession) {
    recordAuthFailure(clientKey);
    return { ok: false, status: 401, error: 'Invalid session cookie' };
  }
  const sessionCookie = cookies.get(SESSION_COOKIE_NAME);
  if (sessionCookie) {
    const sessionPayload = verifySessionTokenDetailed(sessionCookie);
    if (sessionPayload) {
      return {
        ok: true,
        actor: { kind: sessionPayload.kind, id: sessionPayload.sub },
        authMethod: 'cookie',
        sessionPayload,
      };
    }
    recordAuthFailure(clientKey);
    return { ok: false, status: 401, error: 'Invalid or expired session' };
  }

  return { ok: false, status: 401, error: 'Authentication required' };
}

export type AuthzResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly status: 403; readonly error: string };

export function authorizeEngagement(
  rt: ScopeGuardRuntime,
  engagementId: string,
  actor: Actor,
  requiredRoles?: readonly EngagementRole[]
): AuthzResult {
  const actorRoles = rt.memberships.getRoles(engagementId, actor);
  if (actorRoles.length === 0) {
    return { ok: false, status: 403, error: 'Forbidden' };
  }
  if (requiredRoles && requiredRoles.length > 0) {
    const allowed = requiredRoles.some((r) => actorRoles.includes(r));
    if (!allowed) {
      return { ok: false, status: 403, error: 'Forbidden' };
    }
  }
  return { ok: true };
}

export { SESSION_COOKIE_NAME };
