import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { executeRun } from '@scope-guard/runner';
import { StartRunInput } from '@scope-guard/schemas';
import { compileScope, parseTarget } from '@scope-guard/scope';
import { getTool, type ToolOutput } from '@scope-guard/tools';
import { authenticateRequest, authorizeEngagement } from '@/lib/auth';
import { guardStateChangingRequest, handleApiError } from '@/lib/http-guard';
import { acquireRunSlot } from '@/lib/run-manager';
import {
  EXECUTION_FAILED_MESSAGE,
  UNAUDITED_FINISH_MESSAGE,
} from '@/lib/run-messages';
import { getRuntime } from '@/lib/runtime';

/** The tool output as a value, so it can be kept next to the audit error. */
function storedOutputValue(outputText: string | undefined): unknown {
  if (outputText === undefined) return null;
  try {
    return JSON.parse(outputText) as unknown;
  } catch {
    return outputText;
  }
}

/**
 * What a completed run is stored as. An unaudited finish cannot be proven
 * later, so it is stored as failed with the reason, keeping the tool output
 * under `output`; both the sync and the async path go through this decision.
 */
function storedRunOutcome(res: {
  readonly runResult: {
    readonly auditedFinish: boolean;
    readonly status: string;
    readonly exitCode?: number;
  };
  readonly outputText?: string;
}): { status: string; exitCode?: number; outputText?: string } {
  if (!res.runResult.auditedFinish) {
    return {
      status: 'failed',
      exitCode: 1,
      outputText: JSON.stringify({
        output: storedOutputValue(res.outputText),
        error: UNAUDITED_FINISH_MESSAGE,
        exitCode: res.runResult.exitCode ?? null,
      }),
    };
  }
  return {
    status: res.runResult.status,
    ...(res.runResult.exitCode !== undefined
      ? { exitCode: res.runResult.exitCode }
      : {}),
    ...(res.outputText !== undefined ? { outputText: res.outputText } : {}),
  };
}

export async function POST(
  req: Request,
  context: { params: Promise<{ id: string }> }
) {
  let slotRelease: (() => void) | undefined;
  try {
    const blocked = guardStateChangingRequest(req);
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

    const authz = authorizeEngagement(rt, id, auth.actor, ['tester']);
    if (!authz.ok) {
      return NextResponse.json({ error: authz.error }, { status: authz.status });
    }

    if (engagement.status !== 'active') {
      return NextResponse.json(
        { error: `Engagement is ${engagement.status}, must be active` },
        { status: 409 }
      );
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
        { error: 'Validation failed' },
        { status: 400 }
      );
    }

    const tool = getTool(parsed.data.tool);
    if (!tool) {
      return NextResponse.json({ error: 'Unknown tool' }, { status: 400 });
    }

    const parsedTarget = parseTarget(parsed.data.target);
    if (!parsedTarget.ok) {
      return NextResponse.json(
        { error: 'Invalid target format' },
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
            error: `${tool.id} requires a full http:// or https:// URL`,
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
          error: 'port-check requires a host:port, ip:port, or URL target',
        },
        { status: 400 }
      );
    }

    const latestApprovedHash = await rt.approvals.latestApprovedHash(id);
    const scopeVersions = rt.scopes.listByEngagement(id);
    const activeScope = scopeVersions.find(
      (sv) => sv.hash === latestApprovedHash
    );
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

    const slot = acquireRunSlot(id, rt);
    if (!slot.ok) {
      return NextResponse.json({ error: slot.error }, { status: slot.status });
    }
    slotRelease = slot.release;

    const url = new URL(req.url);
    const isAsync = url.searchParams.get('async') === 'true';
    const runId = crypto.randomUUID();
    const startedAt = Date.now();

    const executeJob = async () => {
      let toolOutput: ToolOutput | undefined;
      let runFailed = false;
      try {
        const runResult = await executeRun<ToolOutput>({
          runId,
          engagementId: id,
          actor: auth.actor,
          tool: tool.id,
          toolClass: tool.toolClass,
          target: parsed.data.target,
          scope: compiled.scope,
          gate: rt.gate,
          audit: rt.audit,
          deadlineMs: 30_000,
          onDenylistOverride: (info) => {
            console.warn(
              `[api:runs.POST] Denylist override invoked for ${info.ip}:${info.port} (${info.label}) on engagement ${id}`
            );
            void rt.audit.append({
              engagementId: id,
              actor: auth.actor,
              type: 'decision',
              payload: {
                target: { host: info.ip, port: info.port },
                toolClass: tool.toolClass,
                allowed: true,
                reasons: [`DENYLIST_OVERRIDE:${info.label}`],
                matchedRuleIds: [],
                scopeVersionHash: activeScope.hash,
                evaluatedAt: Date.now(),
              },
            });
          },
          task: {
            kind: 'callback',
            run: async (ctx) => {
              try {
                const out = await tool.execute(ctx, parsed.data.target);
                toolOutput = out;
                return out;
              } catch (err) {
                runFailed = true;
                console.error(`[api:runs.POST] Run ${runId} tool error:`, err);
                throw err;
              }
            },
          },
        });

        const finishedAt = Date.now();
        const outputText =
          toolOutput !== undefined
            ? JSON.stringify(toolOutput)
            : runFailed
              ? JSON.stringify({ error: 'Run execution failed' })
              : undefined;

        if (!runResult.auditedFinish) {
          console.error(
            `[api:runs.POST] Failed to audit run_finished for run ${runResult.runId}`
          );
        }

        return {
          runResult,
          toolOutput,
          runFailed,
          finishedAt,
          outputText,
        };
      } finally {
        slot.release();
      }
    };

    if (isAsync) {
      rt.runs.saveRun({
        id: runId,
        engagementId: id,
        tool: tool.id,
        toolClass: tool.toolClass,
        target: parsed.data.target,
        scopeVersionId: activeScope.id,
        scopeVersionHash: activeScope.hash,
        status: 'running',
        startedAt,
      });

      slotRelease = undefined; // transferred to background job
      void executeJob()
        .then((res) => {
          rt.runs.updateRun(
            {
              id: res.runResult.runId,
              engagementId: id,
              tool: tool.id,
              toolClass: tool.toolClass,
              target: parsed.data.target,
              scopeVersionId: activeScope.id,
              scopeVersionHash: activeScope.hash,
              ...storedRunOutcome(res),
              startedAt,
              finishedAt: res.finishedAt,
            },
            res.runResult.connectionLogs
          );
        })
        .catch((err) => {
          console.error(`[api:runs.POST] Async run ${runId} failed:`, err);
          rt.runs.updateRun({
            id: runId,
            engagementId: id,
            tool: tool.id,
            toolClass: tool.toolClass,
            target: parsed.data.target,
            scopeVersionId: activeScope.id,
            scopeVersionHash: activeScope.hash,
            status: 'failed',
            exitCode: 1,
            startedAt,
            finishedAt: Date.now(),
            outputText: JSON.stringify({ error: EXECUTION_FAILED_MESSAGE }),
          });
        });

      return NextResponse.json(
        { run: { id: runId, status: 'running' } },
        { status: 202 }
      );
    }

    const res = await executeJob();
    slotRelease = undefined;
    const outcome = storedRunOutcome(res);
    rt.runs.saveRun(
      {
        id: res.runResult.runId,
        engagementId: id,
        tool: tool.id,
        toolClass: tool.toolClass,
        target: parsed.data.target,
        scopeVersionId: activeScope.id,
        scopeVersionHash: activeScope.hash,
        ...outcome,
        startedAt,
        finishedAt: res.finishedAt,
      },
      res.runResult.connectionLogs
    );

    if (!res.runResult.auditedFinish) {
      // The run happened but its finish is not in the audit log, so it cannot be
      // proven later. Report that as a failure rather than a completed run.
      return NextResponse.json(
        {
          error: UNAUDITED_FINISH_MESSAGE,
          run: { id: res.runResult.runId, status: outcome.status },
        },
        { status: 500 }
      );
    }

    return NextResponse.json({
      run: {
        id: res.runResult.runId,
        status: res.runResult.status,
        exitCode: res.runResult.exitCode,
        auditedFinish: res.runResult.auditedFinish,
        output:
          res.toolOutput ??
          (res.runFailed ? { error: 'Run execution failed' } : null),
        connectionLogs: res.runResult.connectionLogs,
      },
    });
  } catch (err) {
    slotRelease?.();
    return handleApiError(err, 'engagements.runs.POST');
  }
}
