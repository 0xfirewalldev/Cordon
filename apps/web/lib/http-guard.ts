import { NextResponse } from 'next/server';

const DEFAULT_DEV_ALLOWED_HOSTS = new Set([
  'localhost:3000',
  '127.0.0.1:3000',
  '[::1]:3000',
  'localhost',
  '127.0.0.1',
  '[::1]',
]);

export function getAllowedHosts(): Set<string> {
  const configured = process.env.SCOPE_GUARD_ALLOWED_HOSTS;
  if (configured !== undefined && configured.trim() !== '') {
    return new Set(
      configured
        .split(',')
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean)
    );
  }
  if (process.env.NODE_ENV === 'production') {
    return new Set();
  }
  return DEFAULT_DEV_ALLOWED_HOSTS;
}

export function validateHostAndOrigin(req: Request): NextResponse | null {
  const allowedHosts = getAllowedHosts();
  const rawHost =
    req.headers.get('host') ??
    (() => {
      try {
        return new URL(req.url).host;
      } catch {
        return null;
      }
    })();

  const host = rawHost?.trim().toLowerCase();
  if (!host || !allowedHosts.has(host)) {
    return NextResponse.json(
      { error: 'Forbidden: host not allowed' },
      { status: 403 }
    );
  }

  const origin = req.headers.get('origin');
  if (origin !== null) {
    if (origin === 'null') {
      return NextResponse.json(
        { error: 'Forbidden: invalid origin' },
        { status: 403 }
      );
    }
    let originHost: string;
    try {
      originHost = new URL(origin).host.toLowerCase();
    } catch {
      return NextResponse.json(
        { error: 'Forbidden: invalid origin' },
        { status: 403 }
      );
    }
    if (originHost !== host || !allowedHosts.has(originHost)) {
      return NextResponse.json(
        { error: 'Forbidden: origin mismatch' },
        { status: 403 }
      );
    }
  }

  return null;
}

export function requireJsonContentType(req: Request): NextResponse | null {
  const ct = req.headers.get('content-type');
  const mediaType = ct?.split(';')[0]?.trim().toLowerCase();
  if (mediaType !== 'application/json') {
    return NextResponse.json(
      { error: 'Content-Type must be application/json' },
      { status: 415 }
    );
  }
  return null;
}

export function guardStateChangingRequest(req: Request): NextResponse | null {
  return validateHostAndOrigin(req) ?? requireJsonContentType(req);
}

export function guardReadRequest(req: Request): NextResponse | null {
  return validateHostAndOrigin(req);
}

export function handleApiError(err: unknown, context: string): NextResponse {
  console.error(`[api:${context}] Unhandled error:`, err);
  return NextResponse.json(
    { error: 'Internal server error' },
    { status: 500 }
  );
}
