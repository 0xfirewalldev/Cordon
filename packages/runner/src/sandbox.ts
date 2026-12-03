import { spawn } from 'node:child_process';

/**
 * Wraps a command in an isolated Linux user, PID, and network namespace via `unshare`
 * (`--user --map-root-user --net --pid --mount-proc --fork`), removing all external
 * interfaces/routes and hiding host `/proc` entries.
 */
export function createNetnsWrapCommand(): (
  command: string,
  args: readonly string[]
) => { readonly command: string; readonly args: readonly string[] } {
  return (command, args) => ({
    command: 'unshare',
    args: [
      '--user',
      '--map-root-user',
      '--net',
      '--pid',
      '--mount-proc',
      '--fork',
      '--',
      command,
      ...args,
    ],
  });
}

const PROTECTED_SANDBOX_ENV_KEYS = new Set([
  'PATH',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'no_proxy',
  'SCOPE_GUARD_PROXY_URL',
  'SCOPE_GUARD_PROXY_TOKEN',
  'SCOPE_GUARD_PROXY_SOCKET',
  'SCOPE_GUARD_BROKER_URL',
  'SCOPE_GUARD_BROKER_TOKEN',
  'SCOPE_GUARD_BROKER_SOCKET',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'NODE_OPTIONS',
]);

export interface SandboxEnvOptions {
  readonly proxyUrl: string;
  readonly proxyToken?: string;
  readonly proxySocketPath?: string;
  readonly brokerUrl: string;
  readonly brokerToken: string;
  readonly brokerSocketPath?: string;
  /** Additional explicit environment variables to expose inside the sandbox. */
  readonly extraEnv?: Readonly<Record<string, string>>;
  /** Base PATH to preserve. Defaults to `process.env.PATH ?? ''`. */
  readonly path?: string;
}

function withProxyCredentials(proxyUrl: string, token?: string): string {
  if (!token) return proxyUrl;
  const parsed = new URL(proxyUrl);
  parsed.username = 'sg';
  parsed.password = token;
  return parsed.toString().replace(/\/$/, '');
}

/**
 * Builds a minimal, scrubbed environment for a sandboxed runner process.
 * Host secrets are excluded; proxy and broker coordinates are injected.
 * Rejects overrides to protected proxy/broker/loader variables.
 */
export function buildSandboxEnv(
  options: SandboxEnvOptions
): Record<string, string> {
  if (options.extraEnv) {
    for (const key of Object.keys(options.extraEnv)) {
      if (
        PROTECTED_SANDBOX_ENV_KEYS.has(key) ||
        PROTECTED_SANDBOX_ENV_KEYS.has(key.toUpperCase())
      ) {
        throw new Error(
          `Cannot override protected sandbox environment variable: ${key}`
        );
      }
    }
  }

  const authedProxyUrl = withProxyCredentials(
    options.proxyUrl,
    options.proxyToken
  );
  return {
    ...options.extraEnv,
    PATH: options.path ?? process.env.PATH ?? '',
    HTTP_PROXY: authedProxyUrl,
    HTTPS_PROXY: authedProxyUrl,
    ALL_PROXY: authedProxyUrl,
    NO_PROXY: '',
    SCOPE_GUARD_PROXY_URL: options.proxyUrl,
    ...(options.proxyToken !== undefined
      ? { SCOPE_GUARD_PROXY_TOKEN: options.proxyToken }
      : {}),
    ...(options.proxySocketPath !== undefined
      ? { SCOPE_GUARD_PROXY_SOCKET: options.proxySocketPath }
      : {}),
    SCOPE_GUARD_BROKER_URL: options.brokerUrl,
    SCOPE_GUARD_BROKER_TOKEN: options.brokerToken,
    ...(options.brokerSocketPath !== undefined
      ? { SCOPE_GUARD_BROKER_SOCKET: options.brokerSocketPath }
      : {}),
  };
}

export interface SandboxedProcessOptions {
  readonly command: string;
  readonly args?: readonly string[];
  readonly cwd?: string;
  readonly env: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
  /** Grace period after SIGTERM before escalating to SIGKILL. Defaults to `2000`. */
  readonly killGraceMs?: number;
  /** Maximum bytes captured from stdout and from stderr individually. Defaults to `1048576` (1 MiB). */
  readonly maxOutputBytes?: number;
  readonly signal?: AbortSignal;
  /**
   * Optional command wrapper (e.g., network namespace / container / bwrap)
   * applied around `[command, ...args]`.
   */
  readonly wrapCommand?: (
    command: string,
    args: readonly string[]
  ) => { readonly command: string; readonly args: readonly string[] };
}

export interface SandboxedProcessResult {
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
  readonly cancelled: boolean;
}

/**
 * Spawns a child process with a scrubbed environment, timeout, and cancellation
 * support.
 */
export function spawnSandboxedProcess(
  options: SandboxedProcessOptions
): Promise<SandboxedProcessResult> {
  const baseArgs = options.args ?? [];
  const wrapped = options.wrapCommand
    ? options.wrapCommand(options.command, baseArgs)
    : { command: options.command, args: baseArgs };

  return new Promise((resolve, reject) => {
    const useProcessGroup = process.platform !== 'win32';
    const child = spawn(wrapped.command, [...wrapped.args], {
      cwd: options.cwd,
      env: { ...options.env } as NodeJS.ProcessEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: useProcessGroup,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    const maxOutputBytes = options.maxOutputBytes ?? 1_048_576;
    const killGraceMs = options.killGraceMs ?? 2000;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let timedOut = false;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;

    child.stdout?.on('data', (chunk: Buffer) => {
      if (stdoutBytes >= maxOutputBytes) return;
      const remaining = maxOutputBytes - stdoutBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      stdoutChunks.push(slice);
      stdoutBytes += slice.length;
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (stderrBytes >= maxOutputBytes) return;
      const remaining = maxOutputBytes - stderrBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      stderrChunks.push(slice);
      stderrBytes += slice.length;
    });

    const signalProcessTree = (sig: NodeJS.Signals) => {
      if (useProcessGroup && child.pid !== undefined) {
        try {
          process.kill(-child.pid, sig);
          return;
        } catch {
          // fallback to direct child kill
        }
      }
      child.kill(sig);
    };

    const terminate = () => {
      if (!child.killed && child.exitCode === null) {
        signalProcessTree('SIGTERM');
        if (killTimer === undefined) {
          killTimer = setTimeout(() => {
            if (child.exitCode === null) {
              signalProcessTree('SIGKILL');
            }
          }, killGraceMs);
          killTimer.unref?.();
        }
      }
    };

    const onAbort = () => {
      cancelled = true;
      terminate();
    };

    if (options.signal) {
      if (options.signal.aborted) {
        onAbort();
      } else {
        options.signal.addEventListener('abort', onAbort, { once: true });
      }
    }

    if (options.timeoutMs !== undefined && options.timeoutMs > 0) {
      timer = setTimeout(() => {
        timedOut = true;
        terminate();
      }, options.timeoutMs);
    }

    const cleanup = () => {
      if (timer !== undefined) clearTimeout(timer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      options.signal?.removeEventListener('abort', onAbort);
    };

    child.once('error', err => {
      cleanup();
      reject(err);
    });

    child.once('close', (exitCode, signal) => {
      cleanup();
      resolve({
        exitCode,
        signal,
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        timedOut,
        cancelled,
      });
    });
  });
}
