import { NextResponse } from 'next/server';
import { getRuntime } from '@/lib/runtime';

export async function GET(
  _req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const rt = getRuntime();
  const engagement = rt.engagements.get(id);
  if (!engagement) {
    return NextResponse.json({ error: 'Engagement not found' }, { status: 404 });
  }

  const [auditRecords, chainVerification] = await Promise.all([
    rt.audit.list(id),
    rt.audit.verify(id),
  ]);

  const approvedHashes = new Set<string>();
  for (const rec of auditRecords) {
    if (rec.type === 'scope_version_approved') {
      approvedHashes.add(rec.payload.versionHash);
    }
  }

  const scopeVersions = rt.scopes.listByEngagement(id).map((sv) => ({
    ...sv,
    approved: approvedHashes.has(sv.hash),
  }));

  return NextResponse.json({
    engagement,
    scopeVersions,
    auditRecords,
    chainVerification,
    runs: rt.runs.listByEngagement(id),
    connectionLogs: rt.runs.listConnectionsByEngagement(id),
  });
}
