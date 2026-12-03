import crypto from 'node:crypto';
import type { Actor, AuditLog } from '@scope-guard/audit';
import {
  startEgressProxy,
  type ConnectionLogEntry,
  type EgressProxy,
} from '@scope-guard/egress-proxy';
import type { Gate } from '@scope-guard/gate';
import {
  hostToString,
  parseTarget,
  type CompiledScope,
  type ToolClassEnum,
} from '@scope-guard/scope';
import {
  createConnectionBroker,
  startBrokerServer,
  type BrokerServer,
  type ConnectionBroker,
} from './broker';
import { createPinnedClient, type PinnedClient } from './pinned-client';
import {
  buildSandboxEnv,
  spawnSandboxedProcess,
  type SandboxedProcessResult,
} from './sandbox';

export type RunStatus = 'succeeded' | 'failed' | 'cancelled' | 'timed_out';

export interface RunCallbackContext {
  readonly runId: string;
  readonly proxyUrl: string;
  readonly proxySocketPath?: string;
  readonly proxyToken: string;
  readonly brokerUrl: string;
  readonly brokerToken: string;
  readonly broker: ConnectionBroker;
  readonly client: PinnedClient;
  readonly env: Readonly<Record<string, string>>;
  readonly signal: AbortSignal;
}

export type RunTask<T = unknown> =
  | {
      readonly kind: 'process';
      readonly command: string;
      readonly args?: readonly string[];
      readonly cwd?: string;
      readonly timeoutMs?: number;
      readonly signal?: AbortSignal;
      readonly extraEnv?: Readonly<Record<string, string>>;
      readonly wrapCommand?: (
        command: string,
        args: readonly string[]
      ) => { readonly command: string; readonly args: readonly string[] };
      readonly allowUnisolatedExperimental?: boolean;
    }
  | {
      readonly kind: 'callback';
      readonly run: (ctx: RunCallbackContext) => Promise<T>;
    };

export interface ExecuteRunOptions<T = unknown> {
  readonly runId?: string;
  readonly engagementId: string;
  readonly actor: Actor;
  readonly tool: string;
  readonly toolClass: ToolClassEnum;
  readonly target: string;
  readonly scope: CompiledScope;
  readonly gate: Gate;
  readonly audit: Pick<AuditLog, 'append'>;
  readonly task: RunTask<T>;
  readonly onConnection?: (entry: ConnectionLogEntry) => void;
  readonly now?: () => number;
  readonly brokerSocketPath?: string;
  readonly proxySocketPath?: string;
  readonly requireIsolation?: boolean;
  readonly deadlineMs?: number;
  readonly signal?: AbortSignal;
  readonly deniedPorts?: readonly number[];
  readonly allowDeniedRanges?: boolean;
  readonly onDenylistOverride?: (info: {
    readonly ip: string;
    readonly port: number;
    readonly label: string;
  }) => void;
}

export interface ExecuteRunResult<T = unknown> {
  readonly runId: string;
  readonly status: RunStatus;
  readonly exitCode?: number;
  readonly processResult?: SandboxedProcessResult;
  readonly callbackResult?: T;
  readonly connectionLogs: readonly ConnectionLogEntry[];
  readonly auditedStart: boolean;
  readonly auditedFinish: boolean;
}

function clampExitCode(code: number | null | undefined): number | undefined {
  if (code === null || code === undefined) return undefined;
  return Math.max(-255, Math.min(255, code));
}

/**
 * Runs a sandboxed tool or callback with full Cordon enforcement:
 *   1. Audits `run_started` (fail-closed if audit append fails).
 *   2. Starts a per-run `EgressProxy` (initially empty allowlist) and `BrokerServer`.
 *   3. Executes the task with scrubbed env / pinned client.
 *   4. Tears down the broker and proxy, and audits `run_finished`.
 */
export async function executeRun<T = unknown>(
  options: ExecuteRunOptions<T>
): Promise<ExecuteRunResult<T>> {
  const runId = options.runId ?? crypto.randomUUID();
  const parsed = parseTarget(options.target);
  if (!parsed.ok) {
    throw new RangeError(`Invalid run target: ${options.target}`);
  }

  const requireIsolation =
    options.requireIsolation ?? process.env.NODE_ENV === 'production';
  if (
    options.task.kind === 'process' &&
    requireIsolation &&
    !options.task.wrapCommand &&
    !options.task.allowUnisolatedExperimental
  ) {
    throw new Error(
      'Process isolation wrapper (wrapCommand) is required when requireIsolation is enabled'
    );
  }

  const auditTarget = {
    host: hostToString(parsed.target.host),
    ...(parsed.target.port !== undefined ? { port: parsed.target.port } : {}),
    ...(parsed.target.protocol !== undefined
      ? { protocol: parsed.target.protocol }
      : {}),
    ...(parsed.target.url !== undefined
      ? { urlPath: parsed.target.url.path }
      : {}),
  };

  const started = await options.audit.append({
    engagementId: options.engagementId,
    actor: options.actor,
    type: 'run_started',
    payload: {
      runId,
      tool: options.tool,
      target: auditTarget,
      toolClass: options.toolClass,
      scopeVersionHash: options.scope.hash,
    },
  });

  if (!started.ok) {
    throw new Error(`Failed to audit run_started: ${started.code}`);
  }

  let proxy: EgressProxy | undefined;
  let brokerServer: BrokerServer | undefined;
  let status: RunStatus = 'failed';
  let exitCode: number | undefined;
  let processResult: SandboxedProcessResult | undefined;
  let callbackResult: T | undefined;

  const proxyToken = crypto.randomBytes(24).toString('base64url');
  const runController = new AbortController();
  const deadlineMs = options.deadlineMs ?? 60_000;
  const deadlineTimer = setTimeout(() => {
    runController.abort(new Error(`Run exceeded wall-clock deadline (${deadlineMs}ms)`));
  }, deadlineMs);
  const onParentAbort = () => {
    runController.abort(options.signal?.reason);
  };
  options.signal?.addEventListener('abort', onParentAbort, { once: true });

  try {
    proxy = await startEgressProxy({
      runId,
      authToken: proxyToken,
      allowlist: [],
      signal: runController.signal,
      ...(options.proxySocketPath !== undefined
        ? { socketPath: options.proxySocketPath }
        : {}),
      ...(options.deniedPorts !== undefined
        ? { deniedPorts: options.deniedPorts }
        : {}),
      ...(options.allowDeniedRanges !== undefined
        ? { allowDeniedRanges: options.allowDeniedRanges }
        : {}),
      ...(options.onDenylistOverride !== undefined
        ? { onDenylistOverride: options.onDenylistOverride }
        : {}),
      ...(options.onConnection !== undefined
        ? { onConnection: options.onConnection }
        : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });

    const broker = createConnectionBroker({
      gate: options.gate,
      scope: options.scope,
      engagementId: options.engagementId,
      actor: options.actor,
      toolClass: options.toolClass,
      proxy,
    });

    brokerServer = await startBrokerServer(broker, {
      ...(options.brokerSocketPath !== undefined
        ? { socketPath: options.brokerSocketPath }
        : {}),
    });

    const proxyUrl = proxy.url!;
    const env = buildSandboxEnv({
      proxyUrl,
      proxyToken,
      ...(proxy.socketPath !== null ? { proxySocketPath: proxy.socketPath } : {}),
      brokerUrl: brokerServer.url,
      brokerToken: brokerServer.token,
      ...(brokerServer.socketPath !== undefined
        ? { brokerSocketPath: brokerServer.socketPath }
        : {}),
      ...(options.task.kind === 'process' && options.task.extraEnv !== undefined
        ? { extraEnv: options.task.extraEnv }
        : {}),
    });

    if (options.task.kind === 'callback') {
      const client = createPinnedClient({
        broker,
        proxyUrl,
        proxyToken,
        ...(proxy.socketPath !== null
          ? { proxySocketPath: proxy.socketPath }
          : {}),
      });
      try {
        callbackResult = await options.task.run({
          runId,
          proxyUrl,
          ...(proxy.socketPath !== null
            ? { proxySocketPath: proxy.socketPath }
            : {}),
          proxyToken,
          brokerUrl: brokerServer.url,
          brokerToken: brokerServer.token,
          broker,
          client,
          env,
          signal: runController.signal,
        });
        status = 'succeeded';
        exitCode = 0;
      } catch {
        status = runController.signal.aborted ? 'timed_out' : 'failed';
        exitCode = 1;
      }
    } else {
      try {
        const combinedSignal = options.task.signal
          ? AbortSignal.any([runController.signal, options.task.signal])
          : runController.signal;
        processResult = await spawnSandboxedProcess({
          command: options.task.command,
          args: options.task.args,
          cwd: options.task.cwd,
          env,
          timeoutMs: options.task.timeoutMs,
          signal: combinedSignal,
          wrapCommand: options.task.wrapCommand,
        });
        exitCode = clampExitCode(processResult.exitCode);
        if (processResult.cancelled) {
          status = 'cancelled';
        } else if (processResult.timedOut) {
          status = 'timed_out';
        } else if (processResult.exitCode === 0) {
          status = 'succeeded';
        } else {
          status = 'failed';
        }
      } catch {
        status = 'failed';
      }
    }
  } finally {
    clearTimeout(deadlineTimer);
    options.signal?.removeEventListener('abort', onParentAbort);
    if (brokerServer !== undefined) {
      await brokerServer.close();
    }
    if (proxy !== undefined) {
      await proxy.close();
    }
  }

  const finished = await options.audit.append({
    engagementId: options.engagementId,
    actor: options.actor,
    type: 'run_finished',
    payload: {
      runId,
      status,
      ...(exitCode !== undefined ? { exitCode } : {}),
    },
  });

  return {
    runId,
    status,
    ...(exitCode !== undefined ? { exitCode } : {}),
    ...(processResult !== undefined ? { processResult } : {}),
    ...(callbackResult !== undefined ? { callbackResult } : {}),
    connectionLogs: proxy?.getLogs() ?? [],
    auditedStart: true,
    auditedFinish: finished.ok,
  };
}
