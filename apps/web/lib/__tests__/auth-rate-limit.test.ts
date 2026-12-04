import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { authenticateRequest } from '@/lib/auth';

const FAILURE_MAP_KEY = '__scopeGuardAuthFailures';
const MAX_FAILURES = 30;
const MAX_TRACKED_KEYS = 10_000;

type FailureMap = Map<string, { count: number; windowStart: number }>;

function failureMap(): FailureMap | undefined {
  return (globalThis as Record<string, unknown>)[FAILURE_MAP_KEY] as
    | FailureMap
    | undefined;
}

/** Runs one authentication attempt and returns its status (0 when it succeeded). */
function attempt(headers: Record<string, string>): number {
  const result = authenticateRequest(
    new Request('http://localhost:3000/api/engagements', { headers })
  );
  return result.ok ? 0 : result.status;
}

const bearer = (forwardedFor?: string): Record<string, string> => ({
  authorization: 'Bearer not-a-real-token',
  ...(forwardedFor !== undefined ? { 'x-forwarded-for': forwardedFor } : {}),
});

const cookie = (value = 'sg_session=sg1.forged.signature') => ({ cookie: value });

describe('authentication failure rate limiting', () => {
  beforeEach(() => {
    delete (globalThis as Record<string, unknown>)[FAILURE_MAP_KEY];
  });

  afterEach(() => {
    delete (globalThis as Record<string, unknown>)[FAILURE_MAP_KEY];
    vi.unstubAllEnvs();
  });

  it('ignores X-Forwarded-For unless a proxy count is configured', () => {
    for (let i = 0; i < MAX_FAILURES; i++) {
      expect(attempt(bearer(`10.0.0.${i}`))).toBe(401);
    }
    // Rotating the header from here on cannot buy another attempt.
    for (let i = 0; i < 5; i++) {
      expect(attempt(bearer(`198.51.100.${i}`))).toBe(429);
    }
  });

  it('keys on the entry appended by the outermost trusted proxy', () => {
    vi.stubEnv('SCOPE_GUARD_TRUSTED_PROXY_HOPS', '1');

    // One client behind the proxy, rotating the prefix it sends itself.
    for (let i = 0; i < MAX_FAILURES; i++) {
      expect(attempt(bearer(`10.9.9.${i}, 203.0.113.7`))).toBe(401);
    }
    expect(attempt(bearer('10.9.9.9, 203.0.113.7'))).toBe(429);
    expect(attempt(bearer('203.0.113.8'))).toBe(401);
  });

  it('falls back to one shared bucket when no trusted address is present', () => {
    vi.stubEnv('SCOPE_GUARD_TRUSTED_PROXY_HOPS', '2');

    // Missing, malformed, and too-short chains all share the same bucket.
    expect(attempt(bearer())).toBe(401);
    expect(attempt(bearer('not-an-ip'))).toBe(401);
    expect(attempt(bearer('203.0.113.7'))).toBe(401);
    for (let i = 0; i < MAX_FAILURES - 3; i++) {
      expect(attempt(bearer('garbage'))).toBe(401);
    }
    expect(attempt(bearer('garbage'))).toBe(429);
  });

  it('counts failed cookie sessions towards the same budget', () => {
    for (let i = 0; i < MAX_FAILURES; i++) {
      expect(attempt(cookie())).toBe(401);
    }
    expect(attempt(cookie())).toBe(429);
    expect(attempt(bearer('203.0.113.7'))).toBe(429);
  });

  it('counts malformed and duplicate session cookies', () => {
    for (let i = 0; i < MAX_FAILURES; i++) {
      expect(attempt(cookie('sg_session=%E0%A4%A'))).toBe(401);
    }
    expect(attempt(cookie('sg_session=one; sg_session=two'))).toBe(429);
  });

  it('refuses to authenticate in production without a trustworthy client address', () => {
    vi.stubEnv('NODE_ENV', 'production');
    expect(attempt(bearer('203.0.113.7'))).toBe(503); // no proxy count configured

    vi.stubEnv('SCOPE_GUARD_TRUSTED_PROXY_HOPS', '1');
    expect(attempt(bearer())).toBe(503); // proxy appended nothing
    expect(attempt(bearer('not-an-ip'))).toBe(503); // ...nor anything usable
    expect(attempt(bearer('203.0.113.7'))).toBe(401); // a real address authenticates
  });

  it('bounds the failure map by evicting the least recently seen clients', () => {
    vi.stubEnv('SCOPE_GUARD_TRUSTED_PROXY_HOPS', '1');

    for (let i = 0; i < MAX_TRACKED_KEYS + 1_000; i++) {
      attempt(bearer(`2001:db8::${i.toString(16)}`));
    }

    const map = failureMap()!;
    expect(map.size).toBe(MAX_TRACKED_KEYS);
    expect(map.has('2001:db8::0')).toBe(false);
    expect(map.has('2001:db8::2af7')).toBe(true);
  });
});
