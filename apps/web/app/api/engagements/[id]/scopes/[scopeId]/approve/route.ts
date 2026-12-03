import { NextResponse } from 'next/server';
import { ApproveScopeVersionInput } from '@scope-guard/schemas';
import { authenticateRequest, authorizeEngagement } from '@/lib/auth';
import { guardStateChangingRequest, handleApiError } from '@/lib/http-guard';
import { getRuntime } from '@/lib/runtime';

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string; scopeId: string }> }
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
        {
          error:
            'Two-person approval required: only user actors may approve scopes',
        },
        { status: 403 }
      );
    }

    const { id, scopeId } = await context.params;
    const rt = getRuntime();

    const engagement = rt.engagements.get(id);
    if (!engagement) {
      return NextResponse.json(
        { error: 'Engagement not found' },
        { status: 404 }
      );
    }

    const authz = authorizeEngagement(rt, id, auth.actor, ['approver']);
    if (!authz.ok) {
      return NextResponse.json({ error: authz.error }, { status: authz.status });
    }

    if (engagement.status === 'closed') {
      return NextResponse.json(
        { error: 'Closed engagements cannot be modified' },
        { status: 409 }
      );
    }

    const scopeVersion = rt.scopes.get(scopeId);
    if (!scopeVersion || scopeVersion.engagementId !== id) {
      return NextResponse.json(
        { error: 'Scope version not found' },
        { status: 404 }
      );
    }

    let body: unknown;
    try {
      body = await req.json();
    } catch {
      return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
    }

    const parsed = ApproveScopeVersionInput.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    // Two-person approval: approver must be a user different from creator.
    if (auth.actor.id === scopeVersion.createdBy.id) {
      return NextResponse.json(
        {
          error:
            'Two-person approval required: approver must differ from scope creator',
        },
        { status: 403 }
      );
    }

    const now = Date.now();
    if (scopeVersion.version.notAfter <= now) {
      return NextResponse.json(
        { error: 'Cannot approve an expired scope version' },
        { status: 409 }
      );
    }

    const latestApprovedHash = await rt.approvals.latestApprovedHash(id);
    if (latestApprovedHash !== null) {
      const currentApproved = rt.scopes
        .listByEngagement(id)
        .find((sv) => sv.hash === latestApprovedHash);
      if (
        currentApproved &&
        (scopeVersion.hash === currentApproved.hash ||
          scopeVersion.createdAt < currentApproved.createdAt)
      ) {
        return NextResponse.json(
          {
            error:
              'Cannot re-approve or roll back to an older scope version',
          },
          { status: 409 }
        );
      }
    }

    const audited = await rt.audit.append({
      engagementId: id,
      actor: auth.actor,
      type: 'scope_version_approved',
      payload: {
        scopeVersionId: scopeVersion.id,
        versionHash: scopeVersion.hash,
      },
    });

    if (!audited.ok) {
      console.error('[api:approve.POST] Audit append failed:', audited);
      return NextResponse.json(
        { error: 'Failed to record audit event' },
        { status: 500 }
      );
    }

    if (engagement.status === 'draft') {
      const now = Date.now();
      const statusAudited = await rt.audit.append({
        engagementId: id,
        actor: auth.actor,
        type: 'engagement_status_changed',
        payload: {
          from: 'draft',
          to: 'active',
          reason: `Scope ${scopeVersion.id} approved`,
        },
      });
      if (!statusAudited.ok) {
        console.error(
          '[api:approve.POST] Status change audit append failed:',
          statusAudited
        );
        return NextResponse.json(
          { error: 'Failed to record status change audit event' },
          { status: 500 }
        );
      }
      rt.engagements.updateStatus(id, 'active', now);
    }

    return NextResponse.json({
      approved: true,
      scopeVersionId: scopeVersion.id,
    });
  } catch (err) {
    return handleApiError(err, 'engagements.scopes.approve.POST');
  }
}
