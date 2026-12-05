/**
 * Why a run whose finish was not written to the audit log is stored as failed.
 * Shared so the runs API and the dashboard cannot drift apart on the wording.
 */
export const UNAUDITED_FINISH_MESSAGE =
  'Run completed but its completion could not be audited';

/** Stored instead of tool output when the run itself threw. */
export const EXECUTION_FAILED_MESSAGE = 'Run execution failed';

/**
 * The reason recorded in a failed run's stored output, if it has one. A failed
 * run is stored as `{ output, error, exitCode }`; an audited run's output is
 * the tool's own text and carries no reason.
 */
export function storedRunError(outputText: string): string | undefined {
  try {
    const parsed: unknown = JSON.parse(outputText);
    if (parsed === null || typeof parsed !== 'object') return undefined;
    const error = (parsed as { error?: unknown }).error;
    return typeof error === 'string' ? error : undefined;
  } catch {
    return undefined;
  }
}
