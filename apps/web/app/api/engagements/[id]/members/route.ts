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

    if (engagement.status === 'closed') {
      return NextResponse.json(
        { error: 'Closed engagements cannot be modified' },
        { status: 409 }
      );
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

    if (
      parsed.data.actor.id === auth.actor.id &&
      parsed.data.role === 'approver'
    ) {
      return NextResponse.json(
        { error: 'Leads cannot self-grant the approver role' },
        { status: 403 }
      );
    }

    const audited = await rt.audit.append({
      engagementId: id,
      actor: auth.actor,
      type: 'engagement_member_changed',
      payload: {
        action: 'assigned',
        targetActorKind: parsed.data.actor.kind,
        targetActorId: parsed.data.actor.id,
        role: parsed.data.role,
      },
    });

    if (!audited.ok) {
      console.error('[api:members.POST] Audit append failed:', audited);
      return NextResponse.json(
        { error: 'Failed to record audit event' },
        { status: 500 }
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

export async function DELETE(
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

    if (engagement.status === 'closed') {
      return NextResponse.json(
        { error: 'Closed engagements cannot be modified' },
        { status: 409 }
      );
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

    if (parsed.data.role === 'lead') {
      const leads = rt.memberships
        .listByEngagement(id)
        .filter((m) => m.role === 'lead');
      if (
        leads.length <= 1 &&
        leads.some(
          (l) =>
            l.actor.kind === parsed.data.actor.kind &&
            l.actor.id === parsed.data.actor.id
        )
      ) {
        return NextResponse.json(
          { error: 'Cannot revoke the last lead of an engagement' },
          { status: 409 }
        );
      }
    }

    const audited = await rt.audit.append({
      engagementId: id,
      actor: auth.actor,
      type: 'engagement_member_changed',
      payload: {
        action: 'revoked',
        targetActorKind: parsed.data.actor.kind,
        targetActorId: parsed.data.actor.id,
        role: parsed.data.role,
      },
    });

    if (!audited.ok) {
      console.error('[api:members.DELETE] Audit append failed:', audited);
      return NextResponse.json(
        { error: 'Failed to record audit event' },
        { status: 500 }
      );
    }

    rt.memberships.revoke(id, parsed.data.actor, parsed.data.role);

    return NextResponse.json({
      members: rt.memberships.listByEngagement(id),
    });
  } catch (err) {
    return handleApiError(err, 'engagements.members.DELETE');
  }
}
