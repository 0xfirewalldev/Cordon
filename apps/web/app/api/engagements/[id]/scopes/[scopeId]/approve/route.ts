import { NextResponse } from 'next/server';
import { ApproveScopeVersionInput } from '@scope-guard/schemas';
import { getRuntime } from '@/lib/runtime';

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string; scopeId: string }> }
) {
  const { id, scopeId } = await context.params;
  const rt = getRuntime();

  const engagement = rt.engagements.get(id);
  if (!engagement) {
    return NextResponse.json({ error: 'Engagement not found' }, { status: 404 });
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
      { error: 'Validation failed', details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  // Two-person approval: approver must differ from creator.
  if (
    parsed.data.actor.kind === scopeVersion.createdBy.kind &&
    parsed.data.actor.id === scopeVersion.createdBy.id
  ) {
    return NextResponse.json(
      {
        error:
          'Two-person approval required: approver must differ from scope creator',
      },
      { status: 403 }
    );
  }

  const audited = await rt.audit.append({
    engagementId: id,
    actor: parsed.data.actor,
    type: 'scope_version_approved',
    payload: {
      scopeVersionId: scopeVersion.id,
      versionHash: scopeVersion.hash,
    },
  });

  if (!audited.ok) {
    return NextResponse.json(
      { error: `Audit append failed: ${audited.code}` },
      { status: 500 }
    );
  }

  if (engagement.status === 'draft') {
    const now = Date.now();
    rt.engagements.updateStatus(id, 'active', now);
    await rt.audit.append({
      engagementId: id,
      actor: parsed.data.actor,
      type: 'engagement_status_changed',
      payload: {
        from: 'draft',
        to: 'active',
        reason: `Scope ${scopeVersion.id} approved`,
      },
    });
  }

  return NextResponse.json({ approved: true, scopeVersionId: scopeVersion.id });
}
