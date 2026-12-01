import { spawn } from 'node:child_process';

/**
 * Wraps a command in an isolated Linux network namespace via `unshare`
 * (`--user --map-root-user --net`), removing all external interfaces and routes.
 */
export function createNetnsWrapCommand(): (
  command: string,
  args: readonly string[]
) => { readonly command: string; readonly args: readonly string[] } {
  return (command, args) => ({
    command: 'unshare',
    args: ['--user', '--map-root-user', '--net', '--', command, ...args],
  });
}

export interface SandboxEnvOptions {
  readonly proxyUrl: string;
  readonly brokerUrl: string;
  readonly brokerToken: string;
  readonly brokerSocketPath?: string;
  /** Additional explicit environment variables to expose inside the sandbox. */
  readonly extraEnv?: Readonly<Record<string, string>>;
  /** Base PATH to preserve. Defaults to `process.env.PATH ?? ''`. */
  readonly path?: string;
}

/**
 * Builds a minimal, scrubbed environment for a sandboxed runner process.
 * Host secrets are excluded; proxy and broker coordinates are injected.
 */
export function buildSandboxEnv(
  options: SandboxEnvOptions
): Record<string, string> {
  return {
    PATH: options.path ?? process.env.PATH ?? '',
    HTTP_PROXY: options.proxyUrl,
    HTTPS_PROXY: options.proxyUrl,
    ALL_PROXY: options.proxyUrl,
    NO_PROXY: '',
    SCOPE_GUARD_PROXY_URL: options.proxyUrl,
    SCOPE_GUARD_BROKER_URL: options.brokerUrl,
    SCOPE_GUARD_BROKER_TOKEN: options.brokerToken,
    ...(options.brokerSocketPath !== undefined
      ? { SCOPE_GUARD_BROKER_SOCKET: options.brokerSocketPath }
      : {}),
    ...options.extraEnv,
  };
}

export interface SandboxedProcessOptions {
  readonly command: string;
  readonly args?: readonly string[];
  readonly cwd?: string;
  readonly env: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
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
    const child = spawn(wrapped.command, [...wrapped.args], {
      cwd: options.cwd,
      env: { ...options.env } as NodeJS.ProcessEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let timedOut = false;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    child.stdout?.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr?.on('data', (chunk: Buffer) => stderrChunks.push(chunk));

    const terminate = () => {
      if (!child.killed) {
        child.kill('SIGTERM');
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
