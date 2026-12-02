import { NextResponse } from 'next/server';
import { AssignMemberInput } from '@scope-guard/schemas';
import { authenticateRequest, authorizeEngagement } from '@/lib/auth';
import {
  guardReadRequest,
  guardStateChangingRequest,
  handleApiError,
} from '@/lib/http-guard';
import { getRuntime } from '@/lib/runtime';

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const blocked = guardReadRequest(req);
    if (blocked) return blocked;

    const auth = authenticateRequest(req);
    if (!auth.ok) {
      return NextResponse.json({ error: auth.error }, { status: auth.status });
    }

    const { id } = await context.params;
    const rt = getRuntime();
    const engagement = rt.engagements.get(id);
    if (!engagement) {
      return NextResponse.json(
        { error: 'Engagement not found' },
        { status: 404 }
      );
    }

    const authz = authorizeEngagement(rt, id, auth.actor);
    if (!authz.ok) {
      return NextResponse.json({ error: authz.error }, { status: authz.status });
    }

    return NextResponse.json({
      members: rt.memberships.listByEngagement(id),
    });
  } catch (err) {
    return handleApiError(err, 'engagements.members.GET');
  }
}

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const blocked = guardStateChangingRequest(req);
    if (blocked) return blocked;

    const auth = authenticateRequest(req);
    if (!auth.ok) {
      return NextResponse.json({ error: auth.error }, { status: auth.status });
    }

    const { id } = await context.params;
    const rt = getRuntime();
    const engagement = rt.engagements.get(id);
    if (!engagement) {
      return NextResponse.json(
        { error: 'Engagement not found' },
        { status: 404 }
      );
    }

    const authz = authorizeEngagement(rt, id, auth.actor, ['lead']);
    if (!authz.ok) {
      return NextResponse.json({ error: authz.error }, { status: authz.status });
    }

    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
    }

    const parsed = AssignMemberInput.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    if (parsed.data.actor.kind !== 'user') {
      return NextResponse.json(
        { error: 'Only user actors may be assigned engagement roles' },
        { status: 400 }
      );
    }

    rt.memberships.assign({
      engagementId: id,
      actor: parsed.data.actor,
      role: parsed.data.role,
      assignedAt: Date.now(),
      assignedBy: auth.actor,
    });

    return NextResponse.json(
      { members: rt.memberships.listByEngagement(id) },
      { status: 201 }
    );
  } catch (err) {
    return handleApiError(err, 'engagements.members.POST');
  }
}
