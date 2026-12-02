'use client';

import { useCallback, useEffect, useState } from 'react';

interface Actor {
  kind: 'user' | 'service' | 'system';
  id: string;
}

interface Engagement {
  id: string;
  name: string;
  description: string;
  status: string;
  createdAt: number;
}

interface ScopeVersionItem {
  id: string;
  hash: string;
  approved: boolean;
  createdAt: number;
  createdBy: Actor;
  version: {
    rules: Array<{
      id: string;
      effect: 'include' | 'exclude';
      targetType: string;
      pattern: string;
    }>;
  };
}

interface AuditRecordItem {
  seq: number;
  type: string;
  timestamp: number;
  actor: Actor;
  hash: string;
  payload: Record<string, unknown>;
}

interface RunItem {
  id: string;
  tool: string;
  toolClass: string;
  target: string;
  status: string;
  exitCode?: number;
  startedAt: number;
  outputText?: string;
}

interface ConnectionLogItem {
  seq: number;
  runId?: string;
  protocol: string;
  method: string;
  rawTarget: string;
  ip: string | null;
  port: number | null;
  hostHeader?: string;
  allowed: boolean;
  reason: string;
  statusCode: number;
}

interface EngagementDetail {
  engagement: Engagement;
  scopeVersions: ScopeVersionItem[];
  auditRecords: AuditRecordItem[];
  chainVerification: { ok: boolean; count: number; code?: string };
  runs: RunItem[];
  connectionLogs: ConnectionLogItem[];
}

interface DraftRule {
  id: string;
  effect: 'include' | 'exclude';
  targetType: 'domain' | 'wildcard' | 'ip' | 'cidr';
  pattern: string;
}

export function ScopeGuardDashboard() {
  const [sessionActor, setSessionActor] = useState<Actor | null>(null);
  const [tokenInput, setTokenInput] = useState('');
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<EngagementDetail | null>(null);
  const [tab, setTab] = useState<'scope' | 'run' | 'audit' | 'report'>('scope');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Forms
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [ruleEffect, setRuleEffect] = useState<'include' | 'exclude'>(
    'include'
  );
  const [ruleType, setRuleType] = useState<'domain' | 'wildcard' | 'ip' | 'cidr'>(
    'domain'
  );
  const [rulePattern, setRulePattern] = useState('example.com');
  const [draftRules, setDraftRules] = useState<DraftRule[]>([]);
  const [toolId, setToolId] = useState<'http-probe' | 'http-head' | 'port-check'>(
    'http-probe'
  );
  const [runTarget, setRunTarget] = useState('https://example.com/');

  const loadEngagements = useCallback(async () => {
    const res = await fetch('/api/engagements');
    if (!res.ok) {
      setEngagements([]);
      return;
    }
    const data = await res.json();
    setEngagements(data.engagements ?? []);
    if (!selectedId && data.engagements?.length > 0) {
      setSelectedId(data.engagements[0].id);
    }
  }, [selectedId]);

  const loadDetail = useCallback(async (id: string) => {
    const res = await fetch(`/api/engagements/${id}`);
    if (res.ok) {
      setDetail(await res.json());
    }
  }, []);

  useEffect(() => {
    let ignore = false;
    fetch('/api/auth/session')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!ignore && data?.actor) {
          setSessionActor(data.actor);
        }
      })
      .catch(() => {
        /* unauthenticated */
      });
    fetch('/api/engagements')
      .then((res) => (res.ok ? res.json() : { engagements: [] }))
      .then((data) => {
        if (ignore) return;
        const list = data.engagements ?? [];
        setEngagements(list);
        setSelectedId((prev) => prev ?? (list[0]?.id ?? null));
      })
      .catch(() => {
        /* handled by user actions */
      });
    return () => {
      ignore = true;
    };
  }, []);

  async function handleSignIn(e: React.FormEvent) {
    e.preventDefault();
    if (!tokenInput.trim()) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch('/api/auth/session', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${tokenInput.trim()}`,
        },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Authentication failed');
        return;
      }
      setSessionActor(data.actor);
      setTokenInput('');
      await loadEngagements();
    } finally {
      setBusy(false);
    }
  }

  async function handleSignOut() {
    setBusy(true);
    try {
      await fetch('/api/auth/session', {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
      });
      setSessionActor(null);
      setEngagements([]);
      setSelectedId(null);
      setDetail(null);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (!selectedId) return;
    let ignore = false;
    fetch(`/api/engagements/${selectedId}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!ignore && data) {
          setDetail(data);
        }
      })
      .catch(() => {
        /* handled by user actions */
      });
    return () => {
      ignore = true;
    };
  }, [selectedId]);

  async function handleCreateEngagement(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim()) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch('/api/engagements', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          name: newName.trim(),
          description: newDesc.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to create engagement');
        return;
      }
      setNewName('');
      setNewDesc('');
      await loadEngagements();
      setSelectedId(data.engagement.id);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateScope(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedId) return;
    setError(null);
    setBusy(true);
    try {
      const now = Date.now();
      const res = await fetch(`/api/engagements/${selectedId}/scopes`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          notBefore: now - 60_000,
          notAfter: now + 7 * 24 * 60 * 60 * 1000,
          rules: [
            {
              id: `rule-${Date.now()}`,
              effect: 'include',
              targetType: ruleType,
              pattern: rulePattern.trim(),
            },
          ],
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to create scope version');
        return;
      }
      await loadDetail(selectedId);
    } finally {
      setBusy(false);
    }
  }

  async function handleApproveScope(scopeId: string) {
    if (!selectedId) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(
        `/api/engagements/${selectedId}/scopes/${scopeId}/approve`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({}),
        }
      );
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to approve scope');
        return;
      }
      await loadDetail(selectedId);
      await loadEngagements();
    } finally {
      setBusy(false);
    }
  }

  async function handleRunTool(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedId) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`/api/engagements/${selectedId}/runs`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          tool: toolId,
          target: runTarget.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to execute run');
        return;
      }
      await loadDetail(selectedId);
      setTab('run');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 flex flex-col">
      <header className="border-b border-zinc-800 px-6 py-4 flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">ScopeGuard</h1>
          <p className="text-xs text-zinc-400">
            Fail-closed scope gating, pinned-IP egress proxy &amp; hash-chained
            audit log
          </p>
        </div>
        <div className="flex items-center gap-2 text-sm">
          {sessionActor ? (
            <>
              <span className="text-zinc-400">
                Signed in as{' '}
                <strong className="text-zinc-100">{sessionActor.id}</strong>
              </span>
              <button
                type="button"
                onClick={handleSignOut}
                disabled={busy}
                className="bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 rounded px-2.5 py-1 text-xs text-zinc-200"
              >
                Sign out
              </button>
            </>
          ) : (
            <form onSubmit={handleSignIn} className="flex items-center gap-2">
              <input
                type="password"
                placeholder="Operator Bearer token"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                className="bg-zinc-900 border border-zinc-700 rounded px-2.5 py-1 text-xs text-zinc-100 w-48"
              />
              <button
                type="submit"
                disabled={busy}
                className="bg-emerald-600 hover:bg-emerald-500 text-white rounded px-2.5 py-1 text-xs font-medium"
              >
                Sign in
              </button>
            </form>
          )}
        </div>
      </header>

      <div className="flex-1 grid grid-cols-1 md:grid-cols-[280px_1fr]">
        <aside className="border-r border-zinc-800 p-4 space-y-6">
          <form onSubmit={handleCreateEngagement} className="space-y-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              New Engagement
            </h2>
            <input
              type="text"
              placeholder="Engagement name"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              className="w-full bg-zinc-900 border border-zinc-800 rounded px-2.5 py-1.5 text-sm"
            />
            <input
              type="text"
              placeholder="Description (optional)"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full bg-zinc-900 border border-zinc-800 rounded px-2.5 py-1.5 text-sm"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-sm font-medium rounded py-1.5"
            >
              Create Engagement
            </button>
          </form>

          <div className="space-y-1.5">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Engagements
            </h2>
            {engagements.length === 0 ? (
              <p className="text-xs text-zinc-500">No engagements yet.</p>
            ) : (
              engagements.map((eng) => (
                <button
                  key={eng.id}
                  onClick={() => setSelectedId(eng.id)}
                  className={`w-full text-left px-3 py-2 rounded border text-sm ${
                    selectedId === eng.id
                      ? 'bg-zinc-900 border-emerald-500/60'
                      : 'border-transparent hover:bg-zinc-900/60'
                  }`}
                >
                  <div className="font-medium truncate">{eng.name}</div>
                  <div className="text-xs text-zinc-400 flex justify-between">
                    <span>{eng.id}</span>
                    <span className="uppercase">{eng.status}</span>
                  </div>
                </button>
              ))
            )}
          </div>
        </aside>

        <main className="p-6 space-y-6">
          {error && (
            <div className="bg-red-950/60 border border-red-800 text-red-200 px-4 py-2.5 rounded text-sm">
              {error}
            </div>
          )}

          {!detail ? (
            <div className="text-zinc-400 text-sm">
              Create or select an engagement to manage scope versions, run tools,
              and inspect audit logs.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-4">
                <div>
                  <h2 className="text-lg font-semibold">
                    {detail.engagement.name}
                  </h2>
                  <p className="text-xs text-zinc-400">
                    {detail.engagement.id} · status:{' '}
                    <span className="text-zinc-200 font-medium">
                      {detail.engagement.status}
                    </span>
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <span
                    className={`px-2.5 py-1 rounded text-xs font-medium ${
                      detail.chainVerification.ok
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-red-950 text-red-300 border border-red-800'
                    }`}
                  >
                    Audit Chain:{' '}
                    {detail.chainVerification.ok ? 'VALID' : 'INVALID'} (
                    {detail.chainVerification.count})
                  </span>
                </div>
              </div>

              <div className="flex gap-2 border-b border-zinc-800 pb-2 text-sm">
                {(['scope', 'run', 'audit', 'report'] as const).map((t) => (
                  <button
                    key={t}
                    onClick={() => setTab(t)}
                    className={`px-3 py-1.5 rounded capitalize ${
                      tab === t
                        ? 'bg-zinc-800 text-white font-medium'
                        : 'text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>

              {tab === 'scope' && (
                <div className="space-y-6">
                  <form
                    onSubmit={handleCreateScope}
                    className="bg-zinc-900/60 border border-zinc-800 rounded p-4 space-y-3"
                  >
                    <h3 className="text-sm font-medium">
                      Create Scope Version
                    </h3>
                    <div className="grid grid-cols-1 sm:grid-cols-[140px_1fr_auto] gap-2">
                      <select
                        value={ruleType}
                        onChange={(e) =>
                          setRuleType(
                            e.target.value as
                              | 'domain'
                              | 'wildcard'
                              | 'ip'
                              | 'cidr'
                          )
                        }
                        className="bg-zinc-950 border border-zinc-700 rounded px-2.5 py-1.5 text-sm"
                      >
                        <option value="domain">domain</option>
                        <option value="wildcard">wildcard</option>
                        <option value="ip">ip</option>
                        <option value="cidr">cidr</option>
                      </select>
                      <input
                        type="text"
                        value={rulePattern}
                        onChange={(e) => setRulePattern(e.target.value)}
                        placeholder={
                          ruleType === 'domain'
                            ? 'example.com'
                            : ruleType === 'wildcard'
                              ? '*.example.com'
                              : ruleType === 'ip'
                                ? '192.0.2.1'
                                : '192.0.2.0/24'
                        }
                        className="bg-zinc-950 border border-zinc-700 rounded px-2.5 py-1.5 text-sm font-mono"
                      />
                      <button
                        type="submit"
                        disabled={busy}
                        className="bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium rounded px-4 py-1.5"
                      >
                        Add Scope
                      </button>
                    </div>
                    {(ruleType === 'domain' || ruleType === 'wildcard') && (
                      <p className="text-xs text-zinc-400">
                        Active tools resolve domains via DNS and also check
                        every resolved IP. Add an{' '}
                        <code className="text-zinc-300">ip</code> or{' '}
                        <code className="text-zinc-300">cidr</code> include rule
                        for the target&apos;s IP(s) to avoid{' '}
                        <code className="text-zinc-300">
                          RESOLVED_IP_OUT_OF_SCOPE
                        </code>
                        .
                      </p>
                    )}
                  </form>

                  <div className="space-y-3">
                    {detail.scopeVersions.map((sv) => (
                      <div
                        key={sv.id}
                        className="border border-zinc-800 rounded p-4 bg-zinc-900/40 flex flex-wrap items-center justify-between gap-4"
                      >
                        <div className="space-y-1">
                          <div className="text-sm font-medium flex items-center gap-2">
                            <span>{sv.id}</span>
                            <span
                              className={`text-xs px-2 py-0.5 rounded ${
                                sv.approved
                                  ? 'bg-emerald-950 text-emerald-300'
                                  : 'bg-amber-950 text-amber-300'
                              }`}
                            >
                              {sv.approved ? 'Approved' : 'Pending Approval'}
                            </span>
                          </div>
                          <div className="text-xs text-zinc-400 font-mono">
                            hash: {sv.hash.slice(0, 16)}… · created by{' '}
                            {sv.createdBy.id}
                          </div>
                          <div className="text-xs text-zinc-300 font-mono">
                            {sv.version.rules
                              .map(
                                (r) =>
                                  `${r.effect}:${r.targetType}:${r.pattern}`
                              )
                              .join(', ')}
                          </div>
                        </div>
                        {!sv.approved && (
                          <button
                            onClick={() => handleApproveScope(sv.id)}
                            disabled={busy}
                            className="bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium rounded px-3 py-1.5"
                          >
                            Approve Scope
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {tab === 'run' && (
                <div className="space-y-6">
                  <form
                    onSubmit={handleRunTool}
                    className="bg-zinc-900/60 border border-zinc-800 rounded p-4 space-y-3"
                  >
                    <h3 className="text-sm font-medium">
                      Execute Sandboxed Tool Run
                    </h3>
                    <div className="grid grid-cols-1 sm:grid-cols-[160px_1fr_auto] gap-2">
                      <select
                        value={toolId}
                        onChange={(e) =>
                          setToolId(
                            e.target.value as
                              | 'http-probe'
                              | 'http-head'
                              | 'port-check'
                          )
                        }
                        className="bg-zinc-950 border border-zinc-700 rounded px-2.5 py-1.5 text-sm"
                      >
                        <option value="http-probe">http-probe</option>
                        <option value="http-head">http-head</option>
                        <option value="port-check">port-check</option>
                      </select>
                      <input
                        type="text"
                        value={runTarget}
                        onChange={(e) => setRunTarget(e.target.value)}
                        placeholder={
                          toolId === 'port-check'
                            ? 'example.com:443'
                            : 'https://example.com/'
                        }
                        className="bg-zinc-950 border border-zinc-700 rounded px-2.5 py-1.5 text-sm font-mono"
                      />
                      <button
                        type="submit"
                        disabled={busy}
                        className="bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium rounded px-4 py-1.5"
                      >
                        Run Tool
                      </button>
                    </div>
                    <p className="text-xs text-zinc-400">
                      {toolId === 'port-check'
                        ? 'Enter host:port, ip:port, or a URL (e.g. example.com:443 or 192.0.2.1:80).'
                        : 'Requires a full http:// or https:// URL (e.g. https://example.com/ or http://192.0.2.1/).'}
                    </p>
                  </form>

                  <div className="space-y-3">
                    {detail.runs.map((run) => (
                      <div
                        key={run.id}
                        className="border border-zinc-800 rounded p-4 bg-zinc-900/40 space-y-2"
                      >
                        <div className="flex justify-between text-sm">
                          <span className="font-medium">
                            {run.tool} →{' '}
                            <span className="font-mono">{run.target}</span>
                          </span>
                          <span className="text-xs uppercase text-zinc-300">
                            {run.status}
                          </span>
                        </div>
                        {run.outputText && (
                          <pre className="text-xs bg-zinc-950 p-3 rounded overflow-x-auto text-zinc-300 font-mono">
                            {run.outputText}
                          </pre>
                        )}
                        {run.outputText?.includes(
                          'RESOLVED_IP_OUT_OF_SCOPE'
                        ) && (
                          <p className="text-xs text-amber-300">
                            Tip: RESOLVED_IP_OUT_OF_SCOPE means the domain
                            resolved to an IP not covered by an{' '}
                            <code>ip</code> or <code>cidr</code> include rule in
                            the active scope.
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {tab === 'audit' && (
                <div className="space-y-6">
                  <div>
                    <h3 className="text-sm font-medium mb-2">
                      Egress Proxy Connection Log ({detail.connectionLogs.length})
                    </h3>
                    <div className="border border-zinc-800 rounded overflow-hidden">
                      <table className="w-full text-xs text-left">
                        <thead className="bg-zinc-900 text-zinc-400">
                          <tr>
                            <th className="p-2">Decision</th>
                            <th className="p-2">Method</th>
                            <th className="p-2">Pinned IP:Port</th>
                            <th className="p-2">Host Header</th>
                            <th className="p-2">Reason</th>
                            <th className="p-2">HTTP</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-zinc-800">
                          {detail.connectionLogs.map((c, idx) => (
                            <tr key={`${c.runId ?? ''}-${c.seq}-${idx}`}>
                              <td className="p-2">
                                <span
                                  className={
                                    c.allowed
                                      ? 'text-emerald-400'
                                      : 'text-red-400'
                                  }
                                >
                                  {c.allowed ? 'ALLOW' : 'DENY'}
                                </span>
                              </td>
                              <td className="p-2 font-mono">{c.method}</td>
                              <td className="p-2 font-mono">
                                {c.ip ? `${c.ip}:${c.port}` : c.rawTarget}
                              </td>
                              <td className="p-2 font-mono">
                                {c.hostHeader ?? '—'}
                              </td>
                              <td className="p-2 font-mono">{c.reason}</td>
                              <td className="p-2">{c.statusCode}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <div>
                    <h3 className="text-sm font-medium mb-2">
                      Audit Chain ({detail.auditRecords.length})
                    </h3>
                    <div className="space-y-2">
                      {detail.auditRecords.map((rec) => (
                        <div
                          key={rec.seq}
                          className="border border-zinc-800 rounded p-3 text-xs bg-zinc-900/40"
                        >
                          <div className="flex justify-between font-mono text-zinc-300">
                            <span>
                              #{rec.seq} · {rec.type} · actor:{rec.actor.id}
                            </span>
                            <span className="text-zinc-500">
                              {rec.hash.slice(0, 12)}…
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {tab === 'report' && (
                <div className="space-y-4">
                  <div className="flex items-center justify-between">
                    <p className="text-sm text-zinc-300">
                      Export a cryptographically verified engagement report.
                    </p>
                    <a
                      href={`/api/engagements/${detail.engagement.id}/report?format=markdown`}
                      className="bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium rounded px-4 py-1.5"
                    >
                      Download Markdown Report
                    </a>
                  </div>
                </div>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
