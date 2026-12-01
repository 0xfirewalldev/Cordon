import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { CreateEngagementInput } from '@scope-guard/schemas';
import { getRuntime } from '@/lib/runtime';

export async function GET() {
  const rt = getRuntime();
  return NextResponse.json({ engagements: rt.engagements.list() });
}

export async function POST(req: Request) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON' }, { status: 400 });
  }

  const parsed = CreateEngagementInput.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Validation failed', details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const rt = getRuntime();
  const now = Date.now();
  const engagement = rt.engagements.create({
    id: `eng-${crypto.randomUUID().slice(0, 8)}`,
    name: parsed.data.name,
    description: parsed.data.description,
    status: 'draft',
    createdAt: now,
    updatedAt: now,
    createdBy: parsed.data.actor,
  });

  return NextResponse.json({ engagement }, { status: 201 });
}
