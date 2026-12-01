import { NextResponse } from 'next/server';
import { executeRun } from '@scope-guard/runner';
import { StartRunInput } from '@scope-guard/schemas';
import { compileScope, parseTarget } from '@scope-guard/scope';
import { getTool, type ToolOutput } from '@scope-guard/tools';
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

  const parsed = StartRunInput.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Validation failed', details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  const tool = getTool(parsed.data.tool);
  if (!tool) {
    return NextResponse.json(
      { error: `Unknown tool: ${parsed.data.tool}` },
      { status: 400 }
    );
  }

  const parsedTarget = parseTarget(parsed.data.target);
  if (!parsedTarget.ok) {
    return NextResponse.json(
      { error: `Invalid target format: ${parsed.data.target}` },
      { status: 400 }
    );
  }

  if (tool.id === 'http-probe' || tool.id === 'http-head') {
    let url: URL;
    try {
      url = new URL(parsed.data.target);
    } catch {
      return NextResponse.json(
        {
          error: `${tool.id} requires a full http:// or https:// URL (e.g. https://example.com/)`,
        },
        { status: 400 }
      );
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return NextResponse.json(
        { error: `${tool.id} only supports http:// and https:// URLs` },
        { status: 400 }
      );
    }
  } else if (
    tool.id === 'port-check' &&
    parsedTarget.target.port === undefined &&
    parsedTarget.target.url === undefined
  ) {
    return NextResponse.json(
      {
        error:
          'port-check requires a host:port, ip:port, or URL target (e.g. example.com:443)',
      },
      { status: 400 }
    );
  }

  // Find the latest approved scope version for this engagement.
  const auditRecords = await rt.audit.list(id);
  let latestApprovedHash: string | null = null;
  for (const rec of auditRecords) {
    if (rec.type === 'scope_version_approved') {
      latestApprovedHash = rec.payload.versionHash;
    }
  }

  const scopeVersions = rt.scopes.listByEngagement(id);
  const activeScope = scopeVersions.find((sv) => sv.hash === latestApprovedHash);
  if (!activeScope) {
    return NextResponse.json(
      { error: 'No approved scope version found for engagement' },
      { status: 409 }
    );
  }

  const compiled = compileScope(activeScope.version);
  if (!compiled.ok) {
    return NextResponse.json(
      { error: 'Stored scope failed compilation' },
      { status: 500 }
    );
  }

  const startedAt = Date.now();
  let toolOutput: ToolOutput | undefined;
  let errorMessage: string | undefined;

  const runResult = await executeRun<ToolOutput>({
    engagementId: id,
    actor: parsed.data.actor,
    tool: tool.id,
    toolClass: tool.toolClass,
    target: parsed.data.target,
    scope: compiled.scope,
    gate: rt.gate,
    audit: rt.audit,
    task: {
      kind: 'callback',
      run: async (ctx) => {
        try {
          const out = await tool.execute(ctx, parsed.data.target);
          toolOutput = out;
          return out;
        } catch (err) {
          errorMessage = err instanceof Error ? err.message : String(err);
          throw err;
        }
      },
    },
  });

  const finishedAt = Date.now();
  const outputText =
    toolOutput !== undefined
      ? JSON.stringify(toolOutput)
      : errorMessage !== undefined
        ? JSON.stringify({ error: errorMessage })
        : undefined;

  rt.runs.saveRun(
    {
      id: runResult.runId,
      engagementId: id,
      tool: tool.id,
      toolClass: tool.toolClass,
      target: parsed.data.target,
      scopeVersionId: activeScope.id,
      scopeVersionHash: activeScope.hash,
      status: runResult.status,
      ...(runResult.exitCode !== undefined
        ? { exitCode: runResult.exitCode }
        : {}),
      startedAt,
      finishedAt,
      ...(outputText !== undefined ? { outputText } : {}),
    },
    runResult.connectionLogs
  );

  return NextResponse.json({
    run: {
      id: runResult.runId,
      status: runResult.status,
      exitCode: runResult.exitCode,
      output: toolOutput ?? (errorMessage ? { error: errorMessage } : null),
      connectionLogs: runResult.connectionLogs,
    },
  });
}
