'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Download,
  FileText,
  LogOut,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Terminal,
  Users,
  X,
} from 'lucide-react';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

type EngagementRole = 'lead' | 'approver' | 'tester';

interface Actor {
  kind: 'user' | 'service' | 'system';
  id: string;
}

interface Engagement {
  id: string;
  name: string;
  description: string;
  status: 'draft' | 'active' | 'paused' | 'closed';
  createdAt: number;
}

interface MemberItem {
  engagementId: string;
  actor: Actor;
  role: EngagementRole;
  assignedAt: number;
  assignedBy: Actor;
}

interface ScopeVersionItem {
  id: string;
  hash: string;
  approved: boolean;
  createdAt: number;
  createdBy: Actor;
  version: {
    notBefore: number;
    notAfter: number;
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
  latestApprovedHash: string | null;
  roles: EngagementRole[];
  members: MemberItem[];
  scopeVersions: ScopeVersionItem[];
  auditRecords: AuditRecordItem[];
  chainVerification: { ok: boolean; count: number; code?: string };
  runs: RunItem[];
  connectionLogs: ConnectionLogItem[];
}

interface ReportSummary {
  generatedAt: number;
  auditChain: {
    valid: boolean;
    recordCount: number;
    headHash?: string;
    errorCode?: string;
  };
  scopeVersionCount: number;
  decisions: { total: number; allowed: number; denied: number };
  runs: {
    total: number;
    succeeded: number;
    failed: number;
    timedOut: number;
    cancelled: number;
  };
  connections: {
    total: number;
    allowed: number;
    refused: number;
    upstreamErrors: number;
  };
}

interface DraftRule {
  id: string;
  effect: 'include' | 'exclude';
  targetType: 'domain' | 'wildcard' | 'ip' | 'cidr';
  pattern: string;
}

const DURATION_OPTIONS: Array<{ label: string; ms: number }> = [
  { label: '1 hour', ms: 60 * 60 * 1000 },
  { label: '24 hours', ms: 24 * 60 * 60 * 1000 },
  { label: '7 days', ms: 7 * 24 * 60 * 60 * 1000 },
  { label: '30 days', ms: 30 * 24 * 60 * 60 * 1000 },
];

function statusBadgeVariant(
  status: string
): 'success' | 'warning' | 'destructive' | 'secondary' {
  switch (status) {
    case 'active':
    case 'succeeded':
      return 'success';
    case 'paused':
    case 'running':
      return 'warning';
    case 'closed':
    case 'failed':
    case 'timed_out':
    case 'cancelled':
      return 'destructive';
    default:
      return 'secondary';
  }
}

const UNAUDITED_RUN_MESSAGE =
  'Run completed but its completion could not be audited';

function formatRunOutput(outputText: string): string {
  try {
    return JSON.stringify(JSON.parse(outputText), null, 2);
  } catch {
    return outputText;
  }
}

const SELECT_CLASS =
  'h-8 rounded-lg border border-input bg-background px-2.5 text-sm text-foreground outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50';

export function CordonDashboard() {
  const [sessionActor, setSessionActor] = useState<Actor | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [tokenInput, setTokenInput] = useState('');
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<EngagementDetail | null>(null);
  const [tab, setTab] = useState<
    'scope' | 'run' | 'members' | 'audit' | 'report'
  >('scope');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Engagement form
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');

  // Scope builder form
  const [ruleEffect, setRuleEffect] = useState<'include' | 'exclude'>(
    'include'
  );
  const [ruleType, setRuleType] = useState<
    'domain' | 'wildcard' | 'ip' | 'cidr'
  >('domain');
  const [rulePattern, setRulePattern] = useState('example.com');
  const [draftRules, setDraftRules] = useState<DraftRule[]>([]);
  const [scopeDurationMs, setScopeDurationMs] = useState<number>(
    7 * 24 * 60 * 60 * 1000
  );

  // Member assignment form
  const [memberIdInput, setMemberIdInput] = useState('');
  const [memberRoleInput, setMemberRoleInput] =
    useState<EngagementRole>('approver');

  // Tool run form
  const [toolId, setToolId] = useState<
    'http-probe' | 'http-head' | 'port-check'
  >('http-probe');
  const [runTarget, setRunTarget] = useState('https://example.com/');

  // Report preview state, keyed by engagement id so switching engagements
  // never shows a stale report (no reset effect needed).
  const [report, setReport] = useState<{
    id: string;
    summary: ReportSummary | null;
    markdown: string | null;
  } | null>(null);
  const reportSummary = report?.id === selectedId ? report.summary : null;
  const reportMarkdown = report?.id === selectedId ? report.markdown : null;

  // Clock for expiry badges. Top-level so render stays pure.
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(t);
  }, []);

  const sessionActorRef = useRef<Actor | null>(null);
  useEffect(() => {
    sessionActorRef.current = sessionActor;
  }, [sessionActor]);

  const loadEngagements = useCallback(async () => {
    const res = await fetch('/api/engagements');
    if (!res.ok) {
      setEngagements([]);
      return;
    }
    const data = await res.json();
    const list: Engagement[] = data.engagements ?? [];
    setEngagements(list);
    setSelectedId(prev => prev ?? list[0]?.id ?? null);
  }, []);

  const loadDetail = useCallback(async (id: string) => {
    const res = await fetch(`/api/engagements/${id}`);
    if (res.ok) {
      setDetail(await res.json());
    }
  }, []);

  const fetchReport = useCallback(async (id: string) => {
    const [jsonRes, mdRes] = await Promise.all([
      fetch(`/api/engagements/${id}/report`),
      fetch(`/api/engagements/${id}/report?format=markdown`),
    ]);
    const summary: ReportSummary | null = jsonRes.ok
      ? ((await jsonRes.json()).report ?? null)
      : null;
    const markdown = mdRes.ok ? await mdRes.text() : null;
    return { id, summary, markdown };
  }, []);

  // Manual refresh button
  const loadReport = useCallback(
    async (id: string) => setReport(await fetchReport(id)),
    [fetchReport]
  );

  useEffect(() => {
    let ignore = false;
    fetch('/api/auth/session')
      .then(res => (res.ok ? res.json() : null))
      .then(data => {
        if (ignore) return;
        if (data?.actor) {
          setSessionActor(data.actor);
        }
        setAuthChecked(true);
      })
      .catch(() => {
        if (!ignore) setAuthChecked(true);
      });
    fetch('/api/engagements')
      .then(res => (res.ok ? res.json() : { engagements: [] }))
      .then(data => {
        if (ignore) return;
        const list: Engagement[] = data.engagements ?? [];
        setEngagements(list);
        setSelectedId(prev => prev ?? list[0]?.id ?? null);
      })
      .catch(() => {
        /* handled by user actions */
      });
    return () => {
      ignore = true;
    };
  }, []);

  useEffect(() => {
    const syncSession = () => {
      fetch('/api/auth/session')
        .then(res => (res.ok ? res.json() : null))
        .then(data => {
          const nextActor: Actor | null = data?.actor ?? null;
          const prev = sessionActorRef.current;
          if (prev?.id !== nextActor?.id || prev?.kind !== nextActor?.kind) {
            setDetail(null);
            setSessionActor(nextActor);
          }
        })
        .catch(() => {
          /* ignore */
        });
    };
    window.addEventListener('focus', syncSession);
    return () => window.removeEventListener('focus', syncSession);
  }, []);

  useEffect(() => {
    if (!selectedId || !sessionActor) return;
    let ignore = false;
    fetch(`/api/engagements/${selectedId}`)
      .then(res => (res.ok ? res.json() : null))
      .then(data => {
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
  }, [selectedId, sessionActor]);

  useEffect(() => {
    if (tab !== 'report' || !selectedId || !sessionActor) return;
    let ignore = false;
    fetchReport(selectedId)
      .then(r => {
        if (!ignore) setReport(r);
      })
      .catch(() => {
        /* handled by user actions */
      });
    return () => {
      ignore = true;
    };
  }, [tab, selectedId, sessionActor, fetchReport]);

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
      setReport(null);
    } finally {
      setBusy(false);
    }
  }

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

  async function handleStatusTransition(
    nextStatus: 'active' | 'paused' | 'closed'
  ) {
    if (!selectedId) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`/api/engagements/${selectedId}`, {
        method: 'PATCH',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ status: nextStatus }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? `Failed to transition status to ${nextStatus}`);
        return;
      }
      await loadDetail(selectedId);
      await loadEngagements();
    } finally {
      setBusy(false);
    }
  }

  function handleAddDraftRule() {
    const trimmed = rulePattern.trim();
    if (!trimmed) return;
    setDraftRules(prev => [
      ...prev,
      {
        id: `rule-${Date.now()}-${prev.length + 1}`,
        effect: ruleEffect,
        targetType: ruleType,
        pattern: trimmed,
      },
    ]);
    setRulePattern('');
  }

  async function handleCreateScope(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedId) return;
    const rulesToSubmit =
      draftRules.length > 0
        ? draftRules
        : rulePattern.trim()
          ? [
              {
                id: `rule-${Date.now()}`,
                effect: ruleEffect,
                targetType: ruleType,
                pattern: rulePattern.trim(),
              },
            ]
          : [];
    if (rulesToSubmit.length === 0) {
      setError('Add at least one scope rule before creating a scope version.');
      return;
    }

    setError(null);
    setBusy(true);
    try {
      const now = Date.now();
      const res = await fetch(`/api/engagements/${selectedId}/scopes`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          notBefore: now - 60_000,
          notAfter: now + scopeDurationMs,
          rules: rulesToSubmit,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to create scope version');
        return;
      }
      setDraftRules([]);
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

  async function handleAssignMember(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedId || !memberIdInput.trim()) return;
    setError(null);
    setBusy(true);
    try {
      const res = await fetch(`/api/engagements/${selectedId}/members`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          actor: { kind: 'user', id: memberIdInput.trim() },
          role: memberRoleInput,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error ?? 'Failed to assign role');
        return;
      }
      setMemberIdInput('');
      await loadDetail(selectedId);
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

  const isLead = detail?.roles.includes('lead') ?? false;
  const isApprover = detail?.roles.includes('approver') ?? false;
  const isTester = detail?.roles.includes('tester') ?? false;

  return (
    <div className="bg-background text-foreground flex min-h-screen flex-col">
      <header className="border-border flex flex-wrap items-center justify-between gap-4 border-b px-6 py-4">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="size-5 text-emerald-400" />
          <div>
            <h1 className="text-lg leading-none font-semibold tracking-tight">
              Cordon
            </h1>
            <p className="text-muted-foreground mt-1 text-xs">
              Fail-closed scope gating, pinned-IP egress proxy &amp;
              hash-chained audit log
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {sessionActor ? (
            <>
              <span className="text-muted-foreground text-xs">
                Signed in as{' '}
                <strong className="text-foreground">{sessionActor.id}</strong>
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleSignOut}
                disabled={busy}
              >
                <LogOut className="size-3.5" />
                Sign out
              </Button>
            </>
          ) : (
            <form onSubmit={handleSignIn} className="flex items-center gap-2">
              <Input
                type="password"
                placeholder="Operator Bearer token"
                value={tokenInput}
                onChange={e => setTokenInput(e.target.value)}
                className="w-48"
              />
              <Button type="submit" size="sm" disabled={busy}>
                Sign in
              </Button>
            </form>
          )}
        </div>
      </header>

      {!sessionActor ? (
        <main className="flex flex-1 items-center justify-center p-6">
          <Card className="w-full max-w-md">
            <CardHeader>
              <CardTitle>Operator Sign-In Required</CardTitle>
              <CardDescription>
                {authChecked
                  ? 'Authenticate with an operator Bearer token configured in SCOPE_GUARD_TOKENS (or a signed session token) to view engagements, manage scopes, and run tools.'
                  : 'Checking session…'}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {error && (
                <Alert variant="destructive">
                  <AlertCircle className="size-4" />
                  <AlertTitle>Authentication Error</AlertTitle>
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              <form onSubmit={handleSignIn} className="space-y-3">
                <Input
                  type="password"
                  placeholder="Paste operator Bearer token"
                  value={tokenInput}
                  onChange={e => setTokenInput(e.target.value)}
                />
                <Button
                  type="submit"
                  className="w-full"
                  disabled={busy || !tokenInput.trim()}
                >
                  Sign in
                </Button>
              </form>
            </CardContent>
          </Card>
        </main>
      ) : (
        <div className="grid flex-1 grid-cols-1 md:grid-cols-[290px_1fr]">
          <aside className="border-border bg-card/30 space-y-6 border-r p-4">
            <form onSubmit={handleCreateEngagement} className="space-y-2.5">
              <h2 className="text-muted-foreground text-xs font-semibold tracking-wider uppercase">
                New Engagement
              </h2>
              <Input
                type="text"
                placeholder="Engagement name"
                value={newName}
                onChange={e => setNewName(e.target.value)}
              />
              <Input
                type="text"
                placeholder="Description (optional)"
                value={newDesc}
                onChange={e => setNewDesc(e.target.value)}
              />
              <Button type="submit" className="w-full" disabled={busy}>
                <Plus className="size-3.5" />
                Create Engagement
              </Button>
            </form>

            <div className="space-y-2">
              <h2 className="text-muted-foreground text-xs font-semibold tracking-wider uppercase">
                Engagements ({engagements.length})
              </h2>
              {engagements.length === 0 ? (
                <p className="text-muted-foreground text-xs">
                  No engagements assigned to {sessionActor.id}.
                </p>
              ) : (
                <div className="space-y-1.5">
                  {engagements.map(eng => (
                    <button
                      key={eng.id}
                      onClick={() => setSelectedId(eng.id)}
                      className={`w-full rounded-lg border px-3 py-2 text-left text-sm transition-colors ${
                        selectedId === eng.id
                          ? 'bg-accent border-ring/60'
                          : 'hover:bg-muted/50 border-transparent'
                      }`}
                    >
                      <div className="truncate font-medium">{eng.name}</div>
                      <div className="text-muted-foreground mt-1 flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-mono" title={eng.id}>
                          {eng.id.slice(0, 16)}…
                        </span>
                        <Badge
                          variant={statusBadgeVariant(eng.status)}
                          className="text-[10px] uppercase"
                        >
                          {eng.status}
                        </Badge>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </aside>

          <main className="space-y-6 p-6">
            {error && (
              <Alert variant="destructive">
                <AlertCircle className="size-4" />
                <AlertTitle>Action Failed</AlertTitle>
                <AlertDescription className="flex items-center justify-between gap-3">
                  <span>{error}</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    onClick={() => setError(null)}
                  >
                    Dismiss
                  </Button>
                </AlertDescription>
              </Alert>
            )}

            {!detail ? (
              <Card>
                <CardContent className="text-muted-foreground py-8 text-center text-sm">
                  Create or select an engagement to manage scope versions,
                  roles, tool runs, and audit logs.
                </CardContent>
              </Card>
            ) : (
              <>
                <div className="border-border flex flex-wrap items-center justify-between gap-4 border-b pb-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-lg font-semibold">
                        {detail.engagement.name}
                      </h2>
                      <Badge
                        variant={statusBadgeVariant(detail.engagement.status)}
                        className="uppercase"
                      >
                        {detail.engagement.status}
                      </Badge>
                    </div>
                    <div className="text-muted-foreground flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono">{detail.engagement.id}</span>
                      <span>·</span>
                      <span>roles:</span>
                      {detail.roles.map(r => (
                        <Badge key={r} variant="secondary">
                          {r}
                        </Badge>
                      ))}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {isLead && detail.engagement.status !== 'closed' && (
                      <>
                        {detail.engagement.status === 'active' && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={busy}
                            onClick={() => handleStatusTransition('paused')}
                          >
                            <Pause className="size-3.5" />
                            Pause
                          </Button>
                        )}
                        {(detail.engagement.status === 'paused' ||
                          (detail.engagement.status === 'draft' &&
                            detail.latestApprovedHash !== null)) && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={busy}
                            onClick={() => handleStatusTransition('active')}
                          >
                            <Play className="size-3.5" />
                            Activate
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="destructive"
                          size="sm"
                          disabled={busy}
                          onClick={() => handleStatusTransition('closed')}
                        >
                          <Square className="size-3.5" />
                          Close
                        </Button>
                      </>
                    )}
                    <Badge
                      variant={
                        detail.chainVerification.ok ? 'success' : 'destructive'
                      }
                      className="gap-1 px-2.5 py-1"
                    >
                      {detail.chainVerification.ok ? (
                        <ShieldCheck className="size-3.5" />
                      ) : (
                        <ShieldAlert className="size-3.5" />
                      )}
                      Audit Chain:{' '}
                      {detail.chainVerification.ok ? 'VALID' : 'INVALID'} (
                      {detail.chainVerification.count})
                    </Badge>
                  </div>
                </div>

                <Tabs
                  value={tab}
                  onValueChange={val =>
                    setTab(
                      val as 'scope' | 'run' | 'members' | 'audit' | 'report'
                    )
                  }
                >
                  <TabsList>
                    <TabsTrigger value="scope">Scope</TabsTrigger>
                    <TabsTrigger value="run">
                      <Terminal className="size-3.5" />
                      Run
                    </TabsTrigger>
                    <TabsTrigger value="members">
                      <Users className="size-3.5" />
                      Members
                    </TabsTrigger>
                    <TabsTrigger value="audit">Audit</TabsTrigger>
                    <TabsTrigger value="report">
                      <FileText className="size-3.5" />
                      Report
                    </TabsTrigger>
                  </TabsList>

                  <TabsContent value="scope" className="space-y-6">
                    {isLead ? (
                      <Card>
                        <CardHeader>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <CardTitle className="text-sm">
                              Create Scope Version
                            </CardTitle>
                            <div className="flex items-center gap-2 text-xs">
                              <span className="text-muted-foreground">
                                Valid for:
                              </span>
                              <select
                                value={scopeDurationMs}
                                onChange={e =>
                                  setScopeDurationMs(Number(e.target.value))
                                }
                                className={SELECT_CLASS}
                              >
                                {DURATION_OPTIONS.map(opt => (
                                  <option key={opt.label} value={opt.ms}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                            </div>
                          </div>
                        </CardHeader>
                        <CardContent>
                          <form
                            onSubmit={handleCreateScope}
                            className="space-y-3"
                          >
                            <div className="grid grid-cols-1 gap-2 sm:grid-cols-[110px_120px_1fr_auto]">
                              <select
                                value={ruleEffect}
                                onChange={e =>
                                  setRuleEffect(
                                    e.target.value as 'include' | 'exclude'
                                  )
                                }
                                className={SELECT_CLASS}
                              >
                                <option value="include">include</option>
                                <option value="exclude">exclude</option>
                              </select>
                              <select
                                value={ruleType}
                                onChange={e =>
                                  setRuleType(
                                    e.target.value as
                                      'domain' | 'wildcard' | 'ip' | 'cidr'
                                  )
                                }
                                className={SELECT_CLASS}
                              >
                                <option value="domain">domain</option>
                                <option value="wildcard">wildcard</option>
                                <option value="ip">ip</option>
                                <option value="cidr">cidr</option>
                              </select>
                              <Input
                                type="text"
                                value={rulePattern}
                                onChange={e => setRulePattern(e.target.value)}
                                placeholder={
                                  ruleType === 'domain'
                                    ? 'example.com'
                                    : ruleType === 'wildcard'
                                      ? '*.example.com'
                                      : ruleType === 'ip'
                                        ? '93.184.216.34'
                                        : '93.184.216.0/24'
                                }
                                className="font-mono"
                              />
                              <Button
                                type="button"
                                variant="secondary"
                                onClick={handleAddDraftRule}
                                disabled={!rulePattern.trim()}
                              >
                                <Plus className="size-3.5" />
                                Add Rule
                              </Button>
                            </div>

                            {draftRules.length > 0 && (
                              <div className="space-y-1.5 pt-1">
                                <div className="text-muted-foreground text-xs">
                                  Staged rules ({draftRules.length}):
                                </div>
                                <div className="flex flex-wrap gap-2">
                                  {draftRules.map(r => (
                                    <Badge
                                      key={r.id}
                                      variant="outline"
                                      className="gap-1.5 py-1 font-mono"
                                    >
                                      <span
                                        className={
                                          r.effect === 'include'
                                            ? 'text-emerald-400'
                                            : 'text-destructive'
                                        }
                                      >
                                        {r.effect}
                                      </span>
                                      <span className="text-muted-foreground">
                                        {r.targetType}:
                                      </span>
                                      <span>{r.pattern}</span>
                                      <button
                                        type="button"
                                        onClick={() =>
                                          setDraftRules(prev =>
                                            prev.filter(x => x.id !== r.id)
                                          )
                                        }
                                        className="text-muted-foreground hover:text-foreground ml-0.5"
                                      >
                                        <X className="size-3" />
                                      </button>
                                    </Badge>
                                  ))}
                                </div>
                              </div>
                            )}

                            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                              <p className="text-muted-foreground text-xs">
                                Active tools resolve domains via DNS and also
                                check every resolved IP. Pair a{' '}
                                <code className="text-foreground">domain</code>{' '}
                                rule with an{' '}
                                <code className="text-foreground">ip</code> or{' '}
                                <code className="text-foreground">cidr</code>{' '}
                                rule to avoid{' '}
                                <code className="text-foreground">
                                  RESOLVED_IP_OUT_OF_SCOPE
                                </code>
                                .
                              </p>
                              <Button type="submit" disabled={busy}>
                                Save Scope Version
                              </Button>
                            </div>
                          </form>
                        </CardContent>
                      </Card>
                    ) : (
                      <p className="text-muted-foreground text-xs">
                        Only an engagement{' '}
                        <code className="text-foreground">lead</code> can create
                        new scope versions.
                      </p>
                    )}

                    <div className="space-y-3">
                      {detail.scopeVersions.map(sv => {
                        const isExpired = sv.version.notAfter <= now;
                        const canApprove =
                          !sv.approved &&
                          !isExpired &&
                          isApprover &&
                          sv.createdBy.id !== sessionActor.id;
                        return (
                          <Card key={sv.id}>
                            <CardContent className="flex flex-wrap items-center justify-between gap-4">
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                                  <span className="font-mono text-xs">
                                    {sv.id}
                                  </span>
                                  <Badge
                                    variant={
                                      sv.approved
                                        ? 'success'
                                        : isExpired
                                          ? 'destructive'
                                          : 'warning'
                                    }
                                  >
                                    {sv.approved
                                      ? 'Approved'
                                      : isExpired
                                        ? 'Expired'
                                        : 'Pending Approval'}
                                  </Badge>
                                </div>
                                <div className="text-muted-foreground font-mono text-xs">
                                  hash: {sv.hash.slice(0, 16)}… · created by{' '}
                                  {sv.createdBy.id} · expires{' '}
                                  {new Date(
                                    sv.version.notAfter
                                  ).toLocaleString()}
                                </div>
                                <div className="text-foreground/90 font-mono text-xs">
                                  {sv.version.rules
                                    .map(
                                      r =>
                                        `${r.effect}:${r.targetType}:${r.pattern}`
                                    )
                                    .join(', ')}
                                </div>
                              </div>
                              {canApprove ? (
                                <Button
                                  size="sm"
                                  onClick={() => handleApproveScope(sv.id)}
                                  disabled={busy}
                                >
                                  Approve Scope
                                </Button>
                              ) : (
                                !sv.approved &&
                                !isExpired && (
                                  <span className="text-muted-foreground text-xs">
                                    {sv.createdBy.id === sessionActor.id
                                      ? 'Two-person rule: another approver must approve'
                                      : !isApprover
                                        ? 'Requires approver role'
                                        : null}
                                  </span>
                                )
                              )}
                            </CardContent>
                          </Card>
                        );
                      })}
                    </div>
                  </TabsContent>

                  <TabsContent value="run" className="space-y-6">
                    {isTester ? (
                      <Card>
                        <CardHeader>
                          <CardTitle className="text-sm">
                            Execute Sandboxed Tool Run
                          </CardTitle>
                          <CardDescription>
                            {detail.engagement.status !== 'active'
                              ? `Engagement must be active to run tools (currently ${detail.engagement.status}).`
                              : toolId === 'port-check'
                                ? 'Enter host:port, ip:port, or a URL (e.g. example.com:443 or 93.184.216.34:80).'
                                : 'Requires a full http:// or https:// URL (e.g. https://example.com/).'}
                          </CardDescription>
                        </CardHeader>
                        <CardContent>
                          <form
                            onSubmit={handleRunTool}
                            className="grid grid-cols-1 gap-2 sm:grid-cols-[160px_1fr_auto]"
                          >
                            <select
                              value={toolId}
                              onChange={e =>
                                setToolId(
                                  e.target.value as
                                    'http-probe' | 'http-head' | 'port-check'
                                )
                              }
                              className={SELECT_CLASS}
                            >
                              <option value="http-probe">http-probe</option>
                              <option value="http-head">http-head</option>
                              <option value="port-check">port-check</option>
                            </select>
                            <Input
                              type="text"
                              value={runTarget}
                              onChange={e => setRunTarget(e.target.value)}
                              placeholder={
                                toolId === 'port-check'
                                  ? 'example.com:443'
                                  : 'https://example.com/'
                              }
                              className="font-mono"
                            />
                            <Button
                              type="submit"
                              disabled={
                                busy || detail.engagement.status !== 'active'
                              }
                            >
                              <Play className="size-3.5" />
                              Run Tool
                            </Button>
                          </form>
                        </CardContent>
                      </Card>
                    ) : (
                      <p className="text-muted-foreground text-xs">
                        Requires the{' '}
                        <code className="text-foreground">tester</code> role on
                        this engagement to execute tool runs.
                      </p>
                    )}

                    <div className="space-y-3">
                      {detail.runs.map(run => (
                        <Card key={run.id}>
                          <CardHeader>
                            <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
                              <CardTitle className="text-sm">
                                {run.tool} →{' '}
                                <span className="font-mono font-normal">
                                  {run.target}
                                </span>
                              </CardTitle>
                              <Badge
                                variant={statusBadgeVariant(run.status)}
                                className="uppercase"
                              >
                                {run.status}
                              </Badge>
                            </div>
                          </CardHeader>
                          {run.outputText && (
                            <CardContent className="space-y-2">
                              <pre className="bg-muted/50 border-border overflow-x-auto rounded-lg border p-3 font-mono text-xs break-all whitespace-pre-wrap">
                                {formatRunOutput(run.outputText)}
                              </pre>
                              {run.outputText.includes(
                                UNAUDITED_RUN_MESSAGE
                              ) && (
                                <p className="text-xs text-amber-400">
                                  Warning: this run finished, but the audit log
                                  has no record of it completing, so its result
                                  cannot be proven. The output above is what the
                                  tool produced; treat the run as unverified.
                                </p>
                              )}
                              {run.outputText.includes(
                                'RESOLVED_IP_OUT_OF_SCOPE'
                              ) && (
                                <p className="text-xs text-amber-400">
                                  Tip: RESOLVED_IP_OUT_OF_SCOPE means the domain
                                  resolved to an IP not covered by an{' '}
                                  <code>ip</code> or <code>cidr</code> include
                                  rule in the active scope.
                                </p>
                              )}
                            </CardContent>
                          )}
                        </Card>
                      ))}
                    </div>
                  </TabsContent>

                  <TabsContent value="members" className="space-y-6">
                    {isLead && (
                      <Card>
                        <CardHeader>
                          <CardTitle className="text-sm">
                            Assign Engagement Role
                          </CardTitle>
                        </CardHeader>
                        <CardContent>
                          <form
                            onSubmit={handleAssignMember}
                            className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_140px_auto]"
                          >
                            <Input
                              type="text"
                              placeholder="User ID (e.g. bob, carol)"
                              value={memberIdInput}
                              onChange={e => setMemberIdInput(e.target.value)}
                              className="font-mono"
                            />
                            <select
                              value={memberRoleInput}
                              onChange={e =>
                                setMemberRoleInput(
                                  e.target.value as EngagementRole
                                )
                              }
                              className={SELECT_CLASS}
                            >
                              <option value="approver">approver</option>
                              <option value="tester">tester</option>
                              <option value="lead">lead</option>
                            </select>
                            <Button
                              type="submit"
                              disabled={busy || !memberIdInput.trim()}
                            >
                              Assign Role
                            </Button>
                          </form>
                        </CardContent>
                      </Card>
                    )}

                    <Card className="overflow-hidden py-0">
                      <Table>
                        <TableHeader>
                          <TableRow>
                            <TableHead>Actor</TableHead>
                            <TableHead>Role</TableHead>
                            <TableHead>Assigned By</TableHead>
                            <TableHead>Assigned At</TableHead>
                          </TableRow>
                        </TableHeader>
                        <TableBody>
                          {detail.members.map(m => (
                            <TableRow
                              key={`${m.actor.kind}-${m.actor.id}-${m.role}`}
                            >
                              <TableCell className="font-mono">
                                {m.actor.id} ({m.actor.kind})
                              </TableCell>
                              <TableCell>
                                <Badge variant="secondary">{m.role}</Badge>
                              </TableCell>
                              <TableCell className="text-muted-foreground font-mono">
                                {m.assignedBy.id}
                              </TableCell>
                              <TableCell className="text-muted-foreground">
                                {new Date(m.assignedAt).toLocaleString()}
                              </TableCell>
                            </TableRow>
                          ))}
                        </TableBody>
                      </Table>
                    </Card>
                  </TabsContent>

                  <TabsContent value="audit" className="space-y-6">
                    <div className="space-y-2">
                      <h3 className="text-sm font-medium">
                        Egress Proxy Connection Log (
                        {detail.connectionLogs.length})
                      </h3>
                      <Card className="overflow-hidden py-0">
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>Decision</TableHead>
                              <TableHead>Method</TableHead>
                              <TableHead>Pinned IP:Port</TableHead>
                              <TableHead>Host Header</TableHead>
                              <TableHead>Reason</TableHead>
                              <TableHead>HTTP</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {detail.connectionLogs.map((c, idx) => (
                              <TableRow
                                key={`${c.runId ?? ''}-${c.seq}-${idx}`}
                              >
                                <TableCell>
                                  <Badge
                                    variant={
                                      c.allowed ? 'success' : 'destructive'
                                    }
                                  >
                                    {c.allowed ? 'ALLOW' : 'DENY'}
                                  </Badge>
                                </TableCell>
                                <TableCell className="font-mono">
                                  {c.method}
                                </TableCell>
                                <TableCell className="font-mono">
                                  {c.ip ? `${c.ip}:${c.port}` : c.rawTarget}
                                </TableCell>
                                <TableCell className="font-mono">
                                  {c.hostHeader ?? '—'}
                                </TableCell>
                                <TableCell className="font-mono">
                                  {c.reason}
                                </TableCell>
                                <TableCell>{c.statusCode}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </Card>
                    </div>

                    <div className="space-y-2">
                      <h3 className="text-sm font-medium">
                        Audit Chain ({detail.auditRecords.length})
                      </h3>
                      <div className="space-y-2">
                        {detail.auditRecords.map(rec => (
                          <details
                            key={rec.seq}
                            className="border-border bg-card rounded-lg border p-3 text-xs"
                          >
                            <summary className="flex cursor-pointer flex-wrap justify-between gap-2 font-mono">
                              <span>
                                #{rec.seq} · {rec.type} · actor:{rec.actor.id}
                              </span>
                              <span className="text-muted-foreground">
                                {new Date(rec.timestamp).toISOString()} ·{' '}
                                {rec.hash.slice(0, 12)}…
                              </span>
                            </summary>
                            <pre className="bg-muted/50 border-border mt-2 overflow-x-auto rounded-md border p-2.5 font-mono">
                              {JSON.stringify(rec.payload, null, 2)}
                            </pre>
                          </details>
                        ))}
                      </div>
                    </div>
                  </TabsContent>

                  <TabsContent value="report" className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <p className="text-muted-foreground text-sm">
                        Cryptographically verified engagement report.
                      </p>
                      <div className="flex items-center gap-2">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => void loadReport(detail.engagement.id)}
                        >
                          <RefreshCw className="size-3.5" />
                          Refresh
                        </Button>
                        <a
                          href={`/api/engagements/${detail.engagement.id}/report?format=markdown`}
                          className="bg-primary text-primary-foreground hover:bg-primary/80 inline-flex h-7 items-center gap-1.5 rounded-lg px-2.5 text-[0.8rem] font-medium"
                        >
                          <Download className="size-3.5" />
                          Download Markdown Report
                        </a>
                      </div>
                    </div>

                    {reportSummary && (
                      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                        <Card>
                          <CardHeader>
                            <CardDescription>Scope Versions</CardDescription>
                            <CardTitle className="text-xl">
                              {reportSummary.scopeVersionCount}
                            </CardTitle>
                          </CardHeader>
                        </Card>
                        <Card>
                          <CardHeader>
                            <CardDescription>Gate Decisions</CardDescription>
                            <CardTitle className="text-xl">
                              {reportSummary.decisions.total}
                            </CardTitle>
                            <CardDescription>
                              {reportSummary.decisions.allowed} allowed ·{' '}
                              {reportSummary.decisions.denied} denied
                            </CardDescription>
                          </CardHeader>
                        </Card>
                        <Card>
                          <CardHeader>
                            <CardDescription>Runs</CardDescription>
                            <CardTitle className="text-xl">
                              {reportSummary.runs.total}
                            </CardTitle>
                            <CardDescription>
                              {reportSummary.runs.succeeded} succeeded ·{' '}
                              {reportSummary.runs.failed} failed
                            </CardDescription>
                          </CardHeader>
                        </Card>
                        <Card>
                          <CardHeader>
                            <CardDescription>Connections</CardDescription>
                            <CardTitle className="text-xl">
                              {reportSummary.connections.total}
                            </CardTitle>
                            <CardDescription>
                              {reportSummary.connections.allowed} allowed ·{' '}
                              {reportSummary.connections.refused} refused
                            </CardDescription>
                          </CardHeader>
                        </Card>
                      </div>
                    )}

                    {reportMarkdown && (
                      <Card>
                        <CardContent>
                          <pre className="bg-muted/40 border-border overflow-x-auto rounded-lg border p-4 font-mono text-xs whitespace-pre-wrap">
                            {reportMarkdown}
                          </pre>
                        </CardContent>
                      </Card>
                    )}
                  </TabsContent>
                </Tabs>
              </>
            )}
          </main>
        </div>
      )}
    </div>
  );
}