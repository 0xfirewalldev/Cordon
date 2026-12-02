import { NextResponse } from 'next/server';
import { UpdateEngagementStatusInput } from '@scope-guard/schemas';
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

    const [auditRecords, chainVerification, latestApprovedHash] =
      await Promise.all([
        rt.audit.listAll(id),
        rt.audit.verify(id),
        rt.approvals.latestApprovedHash(id),
      ]);

    const scopeVersions = rt.scopes.listByEngagement(id).map((sv) => ({
      ...sv,
      approved: latestApprovedHash !== null && sv.hash === latestApprovedHash,
    }));

    return NextResponse.json({
      engagement,
      latestApprovedHash,
      roles: rt.memberships.getRoles(id, auth.actor),
      members: rt.memberships.listByEngagement(id),
      scopeVersions,
      auditRecords,
      chainVerification,
      runs: rt.runs.listByEngagement(id),
      connectionLogs: rt.runs.listConnectionsByEngagement(id),
    });
  } catch (err) {
    return handleApiError(err, 'engagements.[id].GET');
  }
}

export async function PATCH(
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
    if (auth.actor.kind !== 'user') {
      return NextResponse.json(
        { error: 'Only user actors may change engagement status' },
        { status: 403 }
      );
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

    const parsed = UpdateEngagementStatusInput.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    const targetStatus = parsed.data.status;
    if (engagement.status === 'closed') {
      return NextResponse.json(
        { error: 'Closed engagements cannot be reopened or modified' },
        { status: 409 }
      );
    }
    if (engagement.status === targetStatus) {
      return NextResponse.json({ engagement });
    }
    if (engagement.status === 'draft' && targetStatus === 'active') {
      const latestHash = await rt.approvals.latestApprovedHash(id);
      if (latestHash === null) {
        return NextResponse.json(
          { error: 'Cannot activate engagement without an approved scope' },
          { status: 409 }
        );
      }
    }

    const now = Date.now();
    const audited = await rt.audit.append({
      engagementId: id,
      actor: auth.actor,
      type: 'engagement_status_changed',
      payload: {
        from: engagement.status,
        to: targetStatus,
        ...(parsed.data.reason !== undefined
          ? { reason: parsed.data.reason }
          : {}),
      },
    });

    if (!audited.ok) {
      console.error('[api:engagements.PATCH] Audit append failed:', audited);
      return NextResponse.json(
        { error: 'Failed to record status change audit event' },
        { status: 500 }
      );
    }

    rt.engagements.updateStatus(id, targetStatus, now);
    const updated = rt.engagements.get(id);
    return NextResponse.json({ engagement: updated });
  } catch (err) {
    return handleApiError(err, 'engagements.[id].PATCH');
  }
}
