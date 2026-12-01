import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { CreateScopeVersionInput } from '@scope-guard/schemas';
import { compileScope, computeScopeHash } from '@scope-guard/scope';
import { getRuntime } from '@/lib/runtime';

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const rt = getRuntime();
  const engagement = rt.engagements.get(id);
  if (!engagement) {
    return NextResponse.json({ error: 'Engagement not found' }, { status: 404 });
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
      { error: 'Validation failed', details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const now = Date.now();
  const draft = {
    id: `sv-${crypto.randomUUID().slice(0, 8)}`,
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
      { error: 'Scope compilation failed', details: compiled.errors },
      { status: 400 }
    );
  }

  const stored = rt.scopes.save({
    id: version.id,
    engagementId: id,
    hash,
    version,
    createdAt: now,
    createdBy: parsed.data.actor,
  });

  const audited = await rt.audit.append({
    engagementId: id,
    actor: parsed.data.actor,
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
    return NextResponse.json(
      { error: `Audit append failed: ${audited.code}` },
      { status: 500 }
    );
  }

  return NextResponse.json({ scopeVersion: stored }, { status: 201 });
}
