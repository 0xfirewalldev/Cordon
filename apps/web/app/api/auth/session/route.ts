import { NextResponse } from 'next/server';
import {
  authenticateRequest,
  SESSION_COOKIE_NAME,
  signSessionToken,
} from '@/lib/auth';
import {
  guardReadRequest,
  guardStateChangingRequest,
  handleApiError,
} from '@/lib/http-guard';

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

    const token = signSessionToken(auth.actor);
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
