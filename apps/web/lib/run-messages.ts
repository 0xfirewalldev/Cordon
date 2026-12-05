/**
 * Why a run whose finish was not written to the audit log is stored as failed.
 * Shared so the runs API and the dashboard cannot drift apart on the wording.
 */
export const UNAUDITED_FINISH_MESSAGE =
  'Run completed but its completion could not be audited';

/** Stored instead of tool output when the run itself threw. */
export const EXECUTION_FAILED_MESSAGE = 'Run execution failed';

/** What a failed run keeps: the tool's result, why it failed, its exit code. */
export type StoredFailure = {
  readonly output: unknown;
  readonly error: string;
  readonly exitCode: number | null;
};

/**
 * A failed run is stored as `{ output, error, exitCode }`; an audited run's
 * output is the tool's own text. Read the wrapper back when it is there.
 */
export function storedFailure(outputText: string): StoredFailure | undefined {
  try {
    const parsed: unknown = JSON.parse(outputText);
    if (parsed === null || typeof parsed !== 'object') return undefined;
    const { output, error, exitCode } = parsed as Record<string, unknown>;
    if (typeof error !== 'string') return undefined;
    return {
      output,
      error,
      exitCode: typeof exitCode === 'number' ? exitCode : null,
    };
  } catch {
    return undefined;
  }
}
