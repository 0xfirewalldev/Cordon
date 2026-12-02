import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { CreateEngagementInput } from '@scope-guard/schemas';
import { authenticateRequest } from '@/lib/auth';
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

    const rt = getRuntime();
    const memberIds = new Set(
      rt.memberships.listEngagementIdsForActor(auth.actor)
    );
    const engagements = rt.engagements
      .list()
      .filter((e) => memberIds.has(e.id));

    return NextResponse.json({ engagements });
  } catch (err) {
    return handleApiError(err, 'engagements.GET');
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
    if (auth.actor.kind !== 'user') {
      return NextResponse.json(
        { error: 'Only user actors may create engagements' },
        { status: 403 }
      );
    }

    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
    }

    const parsed = CreateEngagementInput.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    const rt = getRuntime();
    const now = Date.now();
    const engagement = rt.engagements.create({
      id: `eng-${crypto.randomUUID()}`,
      name: parsed.data.name,
      description: parsed.data.description,
      status: 'draft',
      createdAt: now,
      updatedAt: now,
      createdBy: auth.actor,
    });

    rt.memberships.assign({
      engagementId: engagement.id,
      actor: auth.actor,
      role: 'lead',
      assignedAt: now,
      assignedBy: auth.actor,
    });

    return NextResponse.json({ engagement }, { status: 201 });
  } catch (err) {
    return handleApiError(err, 'engagements.POST');
  }
}
