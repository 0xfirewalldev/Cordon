import crypto from 'node:crypto';
import type { Actor } from '@scope-guard/audit';
import type { EngagementRole } from '@scope-guard/db';
import type { ScopeGuardRuntime } from './runtime';

const SESSION_COOKIE_NAME = 'sg_session';
const TOKEN_PREFIX = 'sg1';

interface SessionPayload {
  sub: string;
  kind: Actor['kind'];
  iat: number;
  exp: number;
}

const globalForAuth = globalThis as unknown as {
  __scopeGuardAuthSecret?: Buffer;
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
  ttlMs = 8 * 60 * 60 * 1000
): string {
  const now = Date.now();
  const payload: SessionPayload = {
    sub: actor.id,
    kind: actor.kind,
    iat: now,
    exp: now + ttlMs,
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const body = `${TOKEN_PREFIX}.${encodedPayload}`;
  const sig = base64UrlEncode(signHmac(body, getAuthSecret()));
  return `${body}.${sig}`;
}

export function verifySessionToken(token: string): Actor | null {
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
    if (
      typeof parsed.sub !== 'string' ||
      parsed.sub.length === 0 ||
      (parsed.kind !== 'user' &&
        parsed.kind !== 'service' &&
        parsed.kind !== 'system') ||
      typeof parsed.exp !== 'number' ||
      parsed.exp <= Date.now()
    ) {
      return null;
    }
    return { kind: parsed.kind, id: parsed.sub };
  } catch {
    return null;
  }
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

function parseCookies(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) return map;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name) {
      map.set(name, decodeURIComponent(val));
    }
  }
  return map;
}

export type AuthResult =
  | { readonly ok: true; readonly actor: Actor }
  | { readonly ok: false; readonly status: 401; readonly error: string };

export function authenticateRequest(req: Request): AuthResult {
  const authHeader = req.headers.get('authorization');
  if (authHeader) {
    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match?.[1]) {
      const token = match[1].trim();
      const configuredActor = matchConfiguredToken(token);
      if (configuredActor) {
        return { ok: true, actor: configuredActor };
      }
      const sessionActor = verifySessionToken(token);
      if (sessionActor) {
        return { ok: true, actor: sessionActor };
      }
    }
    return { ok: false, status: 401, error: 'Invalid authentication token' };
  }

  const cookies = parseCookies(req.headers.get('cookie'));
  const sessionCookie = cookies.get(SESSION_COOKIE_NAME);
  if (sessionCookie) {
    const sessionActor = verifySessionToken(sessionCookie);
    if (sessionActor) {
      return { ok: true, actor: sessionActor };
    }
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
