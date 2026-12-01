import { verifyChain, type AuditRecord } from '@scope-guard/audit';
import type {
  StoredEngagement,
  StoredRun,
  StoredScopeVersion,
} from '@scope-guard/db';
import type { ConnectionLogEntry } from '@scope-guard/egress-proxy';

export interface ReportInput {
  readonly engagement: StoredEngagement;
  readonly scopeVersions: readonly StoredScopeVersion[];
  readonly auditRecords: readonly AuditRecord[];
  readonly runs: readonly StoredRun[];
  readonly connectionLogs: readonly ConnectionLogEntry[];
  readonly generatedAt?: number;
}

export interface EngagementReport {
  readonly generatedAt: number;
  readonly engagement: StoredEngagement;
  readonly auditChain: {
    readonly valid: boolean;
    readonly recordCount: number;
    readonly headHash?: string;
    readonly errorCode?: string;
    readonly errorMessage?: string;
  };
  readonly scopeVersionCount: number;
  readonly decisions: {
    readonly total: number;
    readonly allowed: number;
    readonly denied: number;
  };
  readonly runs: {
    readonly total: number;
    readonly succeeded: number;
    readonly failed: number;
    readonly timedOut: number;
    readonly cancelled: number;
    readonly items: readonly StoredRun[];
  };
  readonly connections: {
    readonly total: number;
    readonly allowed: number;
    readonly refused: number;
    readonly upstreamErrors: number;
    readonly items: readonly ConnectionLogEntry[];
  };
}

export function generateEngagementReport(input: ReportInput): EngagementReport {
  const chain = verifyChain(input.auditRecords, {
    engagementId: input.engagement.id,
  });

  let decisionsTotal = 0;
  let decisionsAllowed = 0;
  let decisionsDenied = 0;
  for (const record of input.auditRecords) {
    if (record.type === 'decision') {
      decisionsTotal++;
      if (record.payload.allowed) decisionsAllowed++;
      else decisionsDenied++;
    }
  }

  let succeeded = 0;
  let failed = 0;
  let timedOut = 0;
  let cancelled = 0;
  for (const run of input.runs) {
    if (run.status === 'succeeded') succeeded++;
    else if (run.status === 'timed_out') timedOut++;
    else if (run.status === 'cancelled') cancelled++;
    else failed++;
  }

  let connAllowed = 0;
  let connRefused = 0;
  let connUpstreamErrors = 0;
  for (const conn of input.connectionLogs) {
    if (!conn.allowed) connRefused++;
    else if (conn.reason === 'UPSTREAM_ERROR') connUpstreamErrors++;
    else connAllowed++;
  }

  return {
    generatedAt: input.generatedAt ?? Date.now(),
    engagement: input.engagement,
    auditChain: chain.ok
      ? {
          valid: true,
          recordCount: chain.count,
          ...(chain.headHash !== null ? { headHash: chain.headHash } : {}),
        }
      : {
          valid: false,
          recordCount: input.auditRecords.length,
          errorCode: chain.code,
          errorMessage: chain.message,
        },
    scopeVersionCount: input.scopeVersions.length,
    decisions: {
      total: decisionsTotal,
      allowed: decisionsAllowed,
      denied: decisionsDenied,
    },
    runs: {
      total: input.runs.length,
      succeeded,
      failed,
      timedOut,
      cancelled,
      items: input.runs,
    },
    connections: {
      total: input.connectionLogs.length,
      allowed: connAllowed,
      refused: connRefused,
      upstreamErrors: connUpstreamErrors,
      items: input.connectionLogs,
    },
  };
}

export function formatReportMarkdown(report: EngagementReport): string {
  const lines: string[] = [
    `# ScopeGuard Engagement Report: ${report.engagement.name}`,
    '',
    `- **Engagement ID**: \`${report.engagement.id}\``,
    `- **Status**: ${report.engagement.status}`,
    `- **Generated At**: ${new Date(report.generatedAt).toISOString()}`,
    `- **Audit Chain**: ${report.auditChain.valid ? 'VALID' : `INVALID (${report.auditChain.errorCode})`} (${report.auditChain.recordCount} records)`,
    ...(report.auditChain.headHash
      ? [`- **Chain Head Hash**: \`${report.auditChain.headHash}\``]
      : []),
    '',
    '## Summary',
    '',
    `| Metric | Value |`,
    `| --- | --- |`,
    `| Scope Versions | ${report.scopeVersionCount} |`,
    `| Gate Decisions | ${report.decisions.total} (${report.decisions.allowed} allowed, ${report.decisions.denied} denied) |`,
    `| Runs | ${report.runs.total} (${report.runs.succeeded} succeeded, ${report.runs.failed} failed, ${report.runs.timedOut} timed out, ${report.runs.cancelled} cancelled) |`,
    `| Egress Connections | ${report.connections.total} (${report.connections.allowed} allowed, ${report.connections.refused} refused, ${report.connections.upstreamErrors} upstream errors) |`,
    '',
  ];

  if (report.runs.items.length > 0) {
    lines.push('## Runs', '');
    for (const run of report.runs.items) {
      lines.push(
        `- \`${run.id}\` — **${run.tool}** (${run.toolClass}) -> \`${run.target}\` [${run.status}]`
      );
    }
    lines.push('');
  }

  if (report.connections.items.length > 0) {
    lines.push('## Egress Connection Log', '');
    for (const c of report.connections.items) {
      const dest =
        c.ip !== null && c.port !== null ? `${c.ip}:${c.port}` : c.rawTarget;
      lines.push(
        `- [${c.allowed ? 'ALLOW' : 'DENY'}] \`${c.method}\` \`${dest}\` (${c.reason}, HTTP ${c.statusCode})`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}
