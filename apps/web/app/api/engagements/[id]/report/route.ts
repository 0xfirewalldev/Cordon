import { NextResponse } from 'next/server';
import {
  formatReportMarkdown,
  generateEngagementReport,
} from '@scope-guard/report';
import { authenticateRequest, authorizeEngagement } from '@/lib/auth';
import { guardReadRequest, handleApiError } from '@/lib/http-guard';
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

    const [auditRecords, head, chainVerification] = await Promise.all([
      rt.audit.listAll(id),
      rt.audit.head(id),
      rt.audit.verify(id),
    ]);
    const anchoredHead = rt.checkpointAnchor.getExpectedHead(id);
    const expectedHeadSeq =
      anchoredHead !== undefined ? anchoredHead.seq : (head?.seq ?? null);
    const report = generateEngagementReport({
      engagement,
      scopeVersions: rt.scopes.listByEngagement(id),
      auditRecords,
      runs: rt.runs.listByEngagement(id),
      connectionLogs: rt.runs.listConnectionsByEngagement(id),
      expectedHeadSeq,
    });
    if (!chainVerification.ok && report.auditChain.valid) {
      return NextResponse.json(
        { error: 'Audit chain verification against anchor failed' },
        { status: 500 }
      );
    }

    const url = new URL(req.url);
    if (url.searchParams.get('format') === 'markdown') {
      return new NextResponse(formatReportMarkdown(report), {
        status: 200,
        headers: {
          'content-type': 'text/markdown; charset=utf-8',
          'content-disposition': `attachment; filename="cordon-${id}.md"`,
        },
      });
    }

    return NextResponse.json({ report });
  } catch (err) {
    return handleApiError(err, 'engagements.report.GET');
  }
}
