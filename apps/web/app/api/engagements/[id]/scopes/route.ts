import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { CreateScopeVersionInput } from '@scope-guard/schemas';
import { compileScope, computeScopeHash } from '@scope-guard/scope';
import { authenticateRequest, authorizeEngagement } from '@/lib/auth';
import { guardStateChangingRequest, handleApiError } from '@/lib/http-guard';
import { getRuntime } from '@/lib/runtime';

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
    if (auth.actor.kind !== 'user') {
      return NextResponse.json(
        { error: 'Only user actors may create scope versions' },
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

    const parsed = CreateScopeVersionInput.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    const now = Date.now();
    const draft = {
      id: `sv-${crypto.randomUUID()}`,
      engagementId: id,
      rules: parsed.data.rules,
      notBefore: parsed.data.notBefore,
      notAfter: parsed.data.notAfter,
      createdAt: now,
    };
    const hash = computeScopeHash(draft);
    const version = { ...draft, hash };
    const compiled = compileScope(version);
    if (!compiled.ok) {
      return NextResponse.json(
        { error: 'Scope compilation failed' },
        { status: 400 }
      );
    }

    const audited = await rt.audit.append({
      engagementId: id,
      actor: auth.actor,
      type: 'scope_version_created',
      payload: {
        scopeVersionId: version.id,
        versionHash: hash,
        ruleCount: version.rules.length,
        notBefore: version.notBefore,
        notAfter: version.notAfter,
      },
    });

    if (!audited.ok) {
      console.error('[api:scopes.POST] Audit append failed:', audited);
      return NextResponse.json(
        { error: 'Failed to record audit event' },
        { status: 500 }
      );
    }

    const stored = rt.scopes.save({
      id: version.id,
      engagementId: id,
      hash,
      version,
      createdAt: now,
      createdBy: auth.actor,
    });

    return NextResponse.json({ scopeVersion: stored }, { status: 201 });
  } catch (err) {
    return handleApiError(err, 'engagements.scopes.POST');
  }
}
