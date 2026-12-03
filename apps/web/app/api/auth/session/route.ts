import { NextResponse } from 'next/server';
import {
  authenticateRequest,
  parseCookies,
  SESSION_COOKIE_NAME,
  signSessionToken,
  verifySessionTokenDetailed,
} from '@/lib/auth';
import {
  guardReadRequest,
  guardStateChangingRequest,
  handleApiError,
} from '@/lib/http-guard';
import { getRuntime } from '@/lib/runtime';

export async function GET(req: Request) {
  try {
    const blocked = guardReadRequest(req);
    if (blocked) return blocked;

    const auth = authenticateRequest(req);
    if (!auth.ok) {
      return NextResponse.json({ error: auth.error }, { status: auth.status });
    }
    return NextResponse.json({ actor: auth.actor });
  } catch (err) {
    return handleApiError(err, 'auth.session.GET');
  }
}

export async function POST(req: Request) {
  try {
    const blocked = guardStateChangingRequest(req);
    if (blocked) return blocked;

    const auth = authenticateRequest(req);
    if (!auth.ok) {
      return NextResponse.json({ error: auth.error }, { status: auth.status });
    }

    // If renewing from an existing cookie session, preserve original authTime
    // (enforcing max lifetime) and revoke the rotated jti.
    const existingPayload = auth.sessionPayload;
    if (existingPayload) {
      getRuntime().revokedSessions.revoke(
        existingPayload.jti,
        existingPayload.exp
      );
    }
    const token = signSessionToken(
      auth.actor,
      undefined,
      existingPayload?.authTime
    );
    const res = NextResponse.json({ actor: auth.actor });
    res.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      path: '/',
      maxAge: 8 * 60 * 60,
    });
    return res;
  } catch (err) {
    return handleApiError(err, 'auth.session.POST');
  }
}

export async function DELETE(req: Request) {
  try {
    const blocked = guardStateChangingRequest(req);
    if (blocked) return blocked;

    const { cookies } = parseCookies(req.headers.get('cookie'));
    const sessionCookie = cookies.get(SESSION_COOKIE_NAME);
    if (sessionCookie) {
      const payload = verifySessionTokenDetailed(sessionCookie);
      if (payload) {
        getRuntime().revokedSessions.revoke(payload.jti, payload.exp);
      }
    }

    const res = NextResponse.json({ ok: true });
    res.cookies.set(SESSION_COOKIE_NAME, '', {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      path: '/',
      maxAge: 0,
    });
    return res;
  } catch (err) {
    return handleApiError(err, 'auth.session.DELETE');
  }
}
