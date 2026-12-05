import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DELETE as deleteSession,
  GET as getSession,
  POST as postSession,
} from '../../auth/session/route';
import { GET as listEngagements, POST as createEngagement } from '../route';
import { GET as getEngagement, PATCH as patchEngagement } from '../[id]/route';
import {
  DELETE as revokeMember,
  POST as assignMember,
} from '../[id]/members/route';
import { GET as getReport } from '../[id]/report/route';
import { POST as startRun } from '../[id]/runs/route';
import { POST as createScope } from '../[id]/scopes/route';
import { POST as approveScope } from '../[id]/scopes/[scopeId]/approve/route';
import { getRuntime } from '@/lib/runtime';
import { storedFailure } from '@/lib/run-messages';

const TOKENS = {
  'token-alice': { id: 'alice', kind: 'user' },
  'token-bob': { id: 'bob', kind: 'user' },
  'token-carol': { id: 'carol', kind: 'user' },
  'token-svc': { id: 'ci-bot', kind: 'service' },
};

let tmpDir: string;

function makeReq(
  url: string,
  options: {
    method?: string;
    token?: string;
    contentType?: string;
    origin?: string;
    host?: string;
    body?: unknown;
  } = {}
): Request {
  const headers = new Headers();
  headers.set('host', options.host ?? 'localhost:3000');
  if (options.token) {
    headers.set('authorization', `Bearer ${options.token}`);
  }
  if (options.contentType !== undefined) {
    headers.set('content-type', options.contentType);
  } else if (options.body !== undefined) {
    headers.set('content-type', 'application/json');
  }
  if (options.origin !== undefined) {
    headers.set('origin', options.origin);
  }
  return new Request(url, {
    method: options.method ?? 'GET',
    headers,
    ...(options.body !== undefined
      ? {
          body:
            typeof options.body === 'string'
              ? options.body
              : JSON.stringify(options.body),
        }
      : {}),
  });
}

describe('web API routes security & workflow', () => {
  beforeAll(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-api-test-'));
    process.env.SCOPE_GUARD_DB_PATH = path.join(tmpDir, 'test.db');
    process.env.SCOPE_GUARD_CHECKPOINT_PATH = path.join(
      tmpDir,
      'test.checkpoints.jsonl'
    );
    process.env.SCOPE_GUARD_AUTH_SECRET = 'test-secret-key-at-least-16-chars';
    process.env.SCOPE_GUARD_TOKENS = JSON.stringify(TOKENS);
    (globalThis as Record<string, unknown>).__scopeGuardRuntime = undefined;
  });

  afterAll(() => {
    (globalThis as Record<string, unknown>).__scopeGuardRuntime = undefined;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects unauthenticated requests, bad Content-Type, and disallowed Origin/Host', async () => {
    const unauthedGet = await listEngagements(
      makeReq('http://localhost:3000/api/engagements')
    );
    expect(unauthedGet.status).toBe(401);

    const badCt = await createEngagement(
      makeReq('http://localhost:3000/api/engagements', {
        method: 'POST',
        token: 'token-alice',
        contentType: 'text/plain',
        body: JSON.stringify({ name: 'CSRF Test' }),
      })
    );
    expect(badCt.status).toBe(415);

    const badOrigin = await createEngagement(
      makeReq('http://localhost:3000/api/engagements', {
        method: 'POST',
        token: 'token-alice',
        origin: 'https://evil.example',
        body: { name: 'CSRF Origin' },
      })
    );
    expect(badOrigin.status).toBe(403);

    const badHost = await listEngagements(
      makeReq('http://evil.example/api/engagements', {
        token: 'token-alice',
        host: 'evil.example',
      })
    );
    expect(badHost.status).toBe(403);
  });

  it('enforces per-engagement roles, two-person approval, status transitions, and expired/rollback blocks', async () => {
    // 1. Alice creates engagement (becomes lead)
    const createRes = await createEngagement(
      makeReq('http://localhost:3000/api/engagements', {
        method: 'POST',
        token: 'token-alice',
        body: { name: 'Alpha Engagement', description: 'test' },
      })
    );
    expect(createRes.status).toBe(201);
    const { engagement } = (await createRes.json()) as {
      engagement: { id: string; status: string };
    };
    const engId = engagement.id;
    expect(engId).toMatch(/^eng-[0-9a-f-]{36}$/);

    // 2. Bob (not a member yet) cannot view engagement
    const bobGet = await getEngagement(
      makeReq(`http://localhost:3000/api/engagements/${engId}`, {
        token: 'token-bob',
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(bobGet.status).toBe(403);

    // 3. Alice assigns Bob as approver and Carol as tester
    const assignBob = await assignMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'POST',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'bob' }, role: 'approver' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(assignBob.status).toBe(201);

    const assignCarol = await assignMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'POST',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'carol' }, role: 'tester' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(assignCarol.status).toBe(201);

    // 4. Alice creates an expired scope version -> Bob cannot approve it
    const now = Date.now();
    const expiredScopeRes = await createScope(
      makeReq(`http://localhost:3000/api/engagements/${engId}/scopes`, {
        method: 'POST',
        token: 'token-alice',
        body: {
          notBefore: now - 120_000,
          notAfter: now - 60_000,
          rules: [
            {
              id: 'r-exp',
              effect: 'include',
              targetType: 'domain',
              pattern: 'example.com',
            },
          ],
        },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(expiredScopeRes.status).toBe(201);
    const { scopeVersion: expiredSv } = (await expiredScopeRes.json()) as {
      scopeVersion: { id: string };
    };

    const approveExpired = await approveScope(
      makeReq(
        `http://localhost:3000/api/engagements/${engId}/scopes/${expiredSv.id}/approve`,
        {
          method: 'POST',
          token: 'token-bob',
          body: {},
        }
      ),
      { params: Promise.resolve({ id: engId, scopeId: expiredSv.id }) }
    );
    expect(approveExpired.status).toBe(409);

    // 5. Alice creates valid scope v1; Alice cannot self-approve; Bob approves -> active
    const sv1Res = await createScope(
      makeReq(`http://localhost:3000/api/engagements/${engId}/scopes`, {
        method: 'POST',
        token: 'token-alice',
        body: {
          notBefore: now - 60_000,
          notAfter: now + 3_600_000,
          rules: [
            {
              id: 'r1',
              effect: 'include',
              targetType: 'domain',
              pattern: 'example.com',
            },
          ],
        },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(sv1Res.status).toBe(201);
    const { scopeVersion: sv1 } = (await sv1Res.json()) as {
      scopeVersion: { id: string };
    };

    const selfApprove = await approveScope(
      makeReq(
        `http://localhost:3000/api/engagements/${engId}/scopes/${sv1.id}/approve`,
        {
          method: 'POST',
          token: 'token-alice',
          body: {},
        }
      ),
      { params: Promise.resolve({ id: engId, scopeId: sv1.id }) }
    );
    expect(selfApprove.status).toBe(403);

    const bobApprove = await approveScope(
      makeReq(
        `http://localhost:3000/api/engagements/${engId}/scopes/${sv1.id}/approve`,
        {
          method: 'POST',
          token: 'token-bob',
          body: {},
        }
      ),
      { params: Promise.resolve({ id: engId, scopeId: sv1.id }) }
    );
    expect(bobApprove.status).toBe(200);

    // 6. Re-approving same/older scope is blocked as rollback
    const reApprove = await approveScope(
      makeReq(
        `http://localhost:3000/api/engagements/${engId}/scopes/${sv1.id}/approve`,
        {
          method: 'POST',
          token: 'token-bob',
          body: {},
        }
      ),
      { params: Promise.resolve({ id: engId, scopeId: sv1.id }) }
    );
    expect(reApprove.status).toBe(409);

    // 7. Alice pauses engagement -> Carol (tester) cannot run while paused
    const pauseRes = await patchEngagement(
      makeReq(`http://localhost:3000/api/engagements/${engId}`, {
        method: 'PATCH',
        token: 'token-alice',
        body: { status: 'paused', reason: 'maintenance' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(pauseRes.status).toBe(200);

    const runWhilePaused = await startRun(
      makeReq(`http://localhost:3000/api/engagements/${engId}/runs`, {
        method: 'POST',
        token: 'token-carol',
        body: { tool: 'http-probe', target: 'https://example.com/' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(runWhilePaused.status).toBe(409);

    // 8. Report verifies anchored audit chain
    const reportRes = await getReport(
      makeReq(`http://localhost:3000/api/engagements/${engId}/report`, {
        token: 'token-bob',
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(reportRes.status).toBe(200);
    const { report } = (await reportRes.json()) as {
      report: { auditChain: { valid: boolean } };
    };
    expect(report.auditChain.valid).toBe(true);

    // 9. Lead cannot self-grant approver, cannot revoke last lead, and closed blocks mutations
    const selfApprover = await assignMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'POST',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'alice' }, role: 'approver' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(selfApprover.status).toBe(403);

    const revokeLastLead = await revokeMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'DELETE',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'alice' }, role: 'lead' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(revokeLastLead.status).toBe(409);

    const closeRes = await patchEngagement(
      makeReq(`http://localhost:3000/api/engagements/${engId}`, {
        method: 'PATCH',
        token: 'token-alice',
        body: { status: 'closed', reason: 'done' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(closeRes.status).toBe(200);

    const scopeAfterClose = await createScope(
      makeReq(`http://localhost:3000/api/engagements/${engId}/scopes`, {
        method: 'POST',
        token: 'token-alice',
        body: {
          notBefore: now - 60_000,
          notAfter: now + 3_600_000,
          rules: [
            {
              id: 'r-closed',
              effect: 'include',
              targetType: 'domain',
              pattern: 'example.com',
            },
          ],
        },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(scopeAfterClose.status).toBe(409);
  });

  /**
   * An engagement with a tester and an approved scope over a target the run
   * cannot actually reach, so a run fails quickly yet still reaches the
   * run_finished append, which is what these tests turn on.
   */
  async function createRunnableEngagement(name: string): Promise<string> {
    const createRes = await createEngagement(
      makeReq('http://localhost:3000/api/engagements', {
        method: 'POST',
        token: 'token-alice',
        body: { name },
      })
    );
    expect(createRes.status).toBe(201);
    const { engagement } = (await createRes.json()) as {
      engagement: { id: string };
    };
    const engId = engagement.id;

    const assignBob = await assignMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'POST',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'bob' }, role: 'approver' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(assignBob.status).toBe(201);

    const assignCarol = await assignMember(
      makeReq(`http://localhost:3000/api/engagements/${engId}/members`, {
        method: 'POST',
        token: 'token-alice',
        body: { actor: { kind: 'user', id: 'carol' }, role: 'tester' },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(assignCarol.status).toBe(201);

    const now = Date.now();
    const scopeRes = await createScope(
      makeReq(`http://localhost:3000/api/engagements/${engId}/scopes`, {
        method: 'POST',
        token: 'token-alice',
        body: {
          notBefore: now - 60_000,
          notAfter: now + 3_600_000,
          rules: [
            {
              id: 'r-ip',
              effect: 'include',
              targetType: 'ip',
              pattern: '127.0.0.1',
            },
          ],
        },
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    expect(scopeRes.status).toBe(201);
    const { scopeVersion } = (await scopeRes.json()) as {
      scopeVersion: { id: string };
    };
    const approveRes = await approveScope(
      makeReq(
        `http://localhost:3000/api/engagements/${engId}/scopes/${scopeVersion.id}/approve`,
        { method: 'POST', token: 'token-bob', body: {} }
      ),
      { params: Promise.resolve({ id: engId, scopeId: scopeVersion.id }) }
    );
    expect(approveRes.status).toBe(200);
    return engId;
  }

  type StoredRun = {
    id: string;
    status: string;
    exitCode?: number;
    outputText?: string;
  };

  async function readStoredRun(
    engId: string,
    runId: string
  ): Promise<StoredRun | undefined> {
    const res = await getEngagement(
      makeReq(`http://localhost:3000/api/engagements/${engId}`, {
        token: 'token-alice',
      }),
      { params: Promise.resolve({ id: engId }) }
    );
    const body = (await res.json()) as { runs: StoredRun[] };
    return body.runs.find((run) => run.id === runId);
  }

  it('returns 500 when the run_finished audit record cannot be written', async () => {
    const engId = await createRunnableEngagement('Unaudited Run');

    const runRequest = () =>
      startRun(
        makeReq(`http://localhost:3000/api/engagements/${engId}/runs`, {
          method: 'POST',
          token: 'token-carol',
          body: { tool: 'port-check', target: '127.0.0.1:9' },
        }),
        { params: Promise.resolve({ id: engId }) }
      );

    // Control: the same run is a 200 while its finish can be audited.
    const audited = await runRequest();
    expect(audited.status).toBe(200);
    expect(
      ((await audited.json()) as { run: { auditedFinish: boolean } }).run
        .auditedFinish
    ).toBe(true);

    // Now make only the run_finished write fail.
    const rt = getRuntime();
    const append = rt.audit.append;
    rt.audit.append = async (event) =>
      event.type === 'run_finished'
        ? { ok: false, code: 'STORE_ERROR', message: 'injected failure' }
        : append.call(rt.audit, event);
    try {
      const res = await runRequest();
      expect(res.status).toBe(500);
      const body = (await res.json()) as {
        error: string;
        run: { id: string; status: string };
      };
      expect(body.error).toMatch(/completion could not be audited/);
      expect(body.run.status).toBe('failed');

      // Stored the same way the async path stores it.
      const stored = await readStoredRun(engId, body.run.id);
      expect(stored?.status).toBe('failed');
      expect(stored?.exitCode).toBe(1);
      const recorded = JSON.parse(stored!.outputText!) as {
        output: unknown;
        error: string;
      };
      expect(recorded.error).toBe(
        'Run completed but its completion could not be audited'
      );
      // What the tool did is still there, next to the error.
      expect(recorded.output).toMatchObject({
        data: { host: '127.0.0.1', port: 9 },
      });
      // The tool's own exit code is kept rather than replaced by the failure.
      expect(recorded).toHaveProperty('exitCode');
    } finally {
      rt.audit.append = append;
    }
  });

  it('records an async run whose finish cannot be audited as failed', async () => {
    const engId = await createRunnableEngagement('Unaudited Async Run');

    const rt = getRuntime();
    const append = rt.audit.append;
    rt.audit.append = async (event) =>
      event.type === 'run_finished'
        ? { ok: false, code: 'STORE_ERROR', message: 'injected failure' }
        : append.call(rt.audit, event);
    try {
      const res = await startRun(
        makeReq(
          `http://localhost:3000/api/engagements/${engId}/runs?async=true`,
          {
            method: 'POST',
            token: 'token-carol',
            body: { tool: 'port-check', target: '127.0.0.1:9' },
          }
        ),
        { params: Promise.resolve({ id: engId }) }
      );
      // The caller gets a 202, so the unaudited finish has to show in the run.
      expect(res.status).toBe(202);
      const { run } = (await res.json()) as { run: { id: string } };

      let stored = await readStoredRun(engId, run.id);
      for (
        let attempt = 0;
        attempt < 100 && stored?.status === 'running';
        attempt++
      ) {
        await new Promise((resolve) => setTimeout(resolve, 20));
        stored = await readStoredRun(engId, run.id);
      }

      expect(stored?.status).toBe('failed');
      expect(stored?.exitCode).toBe(1);
      const recorded = JSON.parse(stored!.outputText!) as {
        output: unknown;
        error: string;
      };
      expect(recorded.error).toBe(
        'Run completed but its completion could not be audited'
      );
      expect(recorded.output).toMatchObject({
        data: { host: '127.0.0.1', port: 9 },
      });
      // A polling client sees the same marker the run card warns on.
      expect(storedFailure(stored!.outputText!)?.error).toBe(recorded.error);
    } finally {
      rt.audit.append = append;
    }
  });

  it('returns 401 on malformed or duplicate session cookies and revokes sessions on DELETE', async () => {
    const malformedRes = await getSession(
      new Request('http://localhost:3000/api/auth/session', {
        headers: {
          host: 'localhost:3000',
          cookie: 'sg_session=%E0%A4%A',
        },
      })
    );
    expect(malformedRes.status).toBe(401);

    const dupRes = await getSession(
      new Request('http://localhost:3000/api/auth/session', {
        headers: {
          host: 'localhost:3000',
          cookie: 'sg_session=one; sg_session=two',
        },
      })
    );
    expect(dupRes.status).toBe(401);

    const loginRes = await postSession(
      makeReq('http://localhost:3000/api/auth/session', {
        method: 'POST',
        token: 'token-alice',
        body: {},
      })
    );
    expect(loginRes.status).toBe(200);
    const setCookie = loginRes.headers.get('set-cookie') ?? '';
    const cookiePair = setCookie.split(';')[0]!;
    expect(cookiePair).toContain('sg_session=');

    const delRes = await deleteSession(
      new Request('http://localhost:3000/api/auth/session', {
        method: 'DELETE',
        headers: {
          host: 'localhost:3000',
          'content-type': 'application/json',
          cookie: cookiePair,
        },
      })
    );
    expect(delRes.status).toBe(200);

    const afterRevoke = await getSession(
      new Request('http://localhost:3000/api/auth/session', {
        headers: {
          host: 'localhost:3000',
          cookie: cookiePair,
        },
      })
    );
    expect(afterRevoke.status).toBe(401);
  });
});
