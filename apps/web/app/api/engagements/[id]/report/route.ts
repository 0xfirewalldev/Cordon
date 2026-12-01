import { NextResponse } from 'next/server';
import {
  formatReportMarkdown,
  generateEngagementReport,
} from '@scope-guard/report';
import { getRuntime } from '@/lib/runtime';

export async function GET(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const rt = getRuntime();
  const engagement = rt.engagements.get(id);
  if (!engagement) {
    return NextResponse.json({ error: 'Engagement not found' }, { status: 404 });
  }

  const auditRecords = await rt.audit.list(id);
  const report = generateEngagementReport({
    engagement,
    scopeVersions: rt.scopes.listByEngagement(id),
    auditRecords,
    runs: rt.runs.listByEngagement(id),
    connectionLogs: rt.runs.listConnectionsByEngagement(id),
  });

  const url = new URL(req.url);
  if (url.searchParams.get('format') === 'markdown') {
    return new NextResponse(formatReportMarkdown(report), {
      status: 200,
      headers: {
        'content-type': 'text/markdown; charset=utf-8',
        'content-disposition': `attachment; filename="scopeguard-${id}.md"`,
      },
    });
  }

  return NextResponse.json({ report });
}
