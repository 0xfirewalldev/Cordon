import { createAuditLog, type Actor } from '@scope-guard/audit';
import { createMemoryStore } from '@scope-guard/audit/testing';
import { describe, expect, it } from 'vitest';
import { formatReportMarkdown, generateEngagementReport } from '../index';

const ALICE: Actor = { kind: 'user', id: 'alice' };
const NOW = 1_700_000_000_000;

describe('@scope-guard/report', () => {
  it('verifies audit chain and renders JSON and Markdown report', async () => {
    let tick = NOW;
    const audit = createAuditLog({
      store: createMemoryStore(),
      now: () => tick++,
    });

    await audit.append({
      engagementId: 'eng-r1',
      actor: ALICE,
      type: 'run_started',
      payload: {
        runId: 'run-1',
        tool: 'http-probe',
        target: { host: 'example.com', port: 443, protocol: 'https' },
        toolClass: 'active-light',
        scopeVersionHash: 'a'.repeat(64),
      },
    });
    await audit.append({
      engagementId: 'eng-r1',
      actor: ALICE,
      type: 'run_finished',
      payload: { runId: 'run-1', status: 'succeeded', exitCode: 0 },
    });

    const records = await audit.list('eng-r1');
    const report = generateEngagementReport({
      generatedAt: NOW + 500,
      engagement: {
        id: 'eng-r1',
        name: 'Report Test',
        description: '',
        status: 'active',
        createdAt: NOW,
        updatedAt: NOW,
        createdBy: ALICE,
      },
      scopeVersions: [],
      auditRecords: records,
      runs: [
        {
          id: 'run-1',
          engagementId: 'eng-r1',
          tool: 'http-probe',
          toolClass: 'active-light',
          target: 'https://example.com/',
          scopeVersionId: 'sv-1',
          scopeVersionHash: 'a'.repeat(64),
          status: 'succeeded',
          exitCode: 0,
          startedAt: NOW,
          finishedAt: NOW + 100,
        },
      ],
      connectionLogs: [
        {
          seq: 0,
          runId: 'run-1',
          timestamp: NOW + 10,
          protocol: 'connect',
          method: 'CONNECT',
          rawTarget: '93.184.216.34:443',
          ip: '93.184.216.34',
          port: 443,
          allowed: true,
          reason: 'ALLOWED',
          statusCode: 200,
        },
      ],
    });

    expect(report.auditChain.valid).toBe(true);
    expect(report.auditChain.recordCount).toBe(2);
    expect(report.runs.succeeded).toBe(1);
    expect(report.connections.allowed).toBe(1);

    const md = formatReportMarkdown(report);
    expect(md).toContain('# ScopeGuard Engagement Report: Report Test');
    expect(md).toContain('**Audit Chain**: VALID (2 records)');
    expect(md).toContain('93.184.216.34:443');
  });

  it('escapes markdown injection in engagement name, run target, and rawTarget, and flags head count mismatch', async () => {
    let tick = NOW;
    const audit = createAuditLog({
      store: createMemoryStore(),
      now: () => tick++,
    });
    await audit.append({
      engagementId: 'eng-esc',
      actor: ALICE,
      type: 'engagement_status_changed',
      payload: { from: 'draft', to: 'active' },
    });
    const records = await audit.list('eng-esc');

    const report = generateEngagementReport({
      generatedAt: NOW + 100,
      engagement: {
        id: 'eng-esc',
        name: 'Evil [link](https://evil.example)\n# Injected `code`',
        description: '',
        status: 'active',
        createdAt: NOW,
        updatedAt: NOW,
        createdBy: ALICE,
      },
      scopeVersions: [],
      auditRecords: records,
      expectedHeadSeq: 5, // mismatch: 1 record vs expected 6
      runs: [
        {
          id: 'run-1',
          engagementId: 'eng-esc',
          tool: 'http-probe',
          toolClass: 'active-light',
          target: 'https://example.com/`injected`\n[bad](http://x)',
          scopeVersionId: 'sv-1',
          scopeVersionHash: 'a'.repeat(64),
          status: 'succeeded',
          startedAt: NOW,
        },
      ],
      connectionLogs: [
        {
          seq: 0,
          timestamp: NOW,
          protocol: 'http',
          method: 'GET',
          rawTarget: 'http://evil/`test`\nline2',
          ip: null,
          port: null,
          allowed: false,
          reason: 'INVALID_TARGET',
          statusCode: 400,
        },
      ],
    });

    expect(report.auditChain.valid).toBe(false);
    expect(report.auditChain.errorCode).toBe('COUNT_MISMATCH');

    const md = formatReportMarkdown(report);
    expect(md).not.toContain('\n# Injected');
    expect(md).toContain('\\[link\\]\\(https://evil.example\\)');
    expect(md).toContain("https://example.com/'injected' [bad](http://x)");
    expect(md).toContain("http://evil/'test' line2");
  });
});
