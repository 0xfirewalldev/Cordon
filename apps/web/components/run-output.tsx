import type { ReactNode } from 'react';
import {
  EXECUTION_FAILED_MESSAGE,
  UNAUDITED_FINISH_MESSAGE,
  storedFailure,
} from '@/lib/run-messages';

/** A stored value as readable text: JSON parsed from a string is indented. */
function formatOutput(value: unknown): string | undefined {
  if (value === null || value === undefined) return undefined;
  if (typeof value !== 'string') return JSON.stringify(value, null, 2);
  try {
    return JSON.stringify(JSON.parse(value), null, 2);
  } catch {
    return value;
  }
}

/** The note a failed run's stored reason calls for, if any. */
function failureNote(error: string | undefined): ReactNode {
  if (error === UNAUDITED_FINISH_MESSAGE) {
    return (
      <>
        Warning: this run finished, but the audit log has no record of it
        completing, so its result cannot be proven. The output above is what the
        tool produced; treat the run as unverified.
      </>
    );
  }
  if (error === EXECUTION_FAILED_MESSAGE) {
    return (
      <>
        Warning: this run did not execute, so there is no tool output to review.
        Start it again if you still need the result.
      </>
    );
  }
  return undefined;
}

/**
 * The output block of a run card, plus the notes that explain it: a run that
 * could not be completed or audited, and a domain that resolved outside scope.
 * A failed run shows the tool's own output, not the wrapper it is stored in.
 */
export function RunOutput({ outputText }: { readonly outputText: string }) {
  const failure = storedFailure(outputText);
  const note = failureNote(failure?.error);
  const shown = note === undefined ? outputText : failure?.output;
  const text = formatOutput(shown);

  return (
    <>
      {text !== undefined && (
        <pre className="bg-muted/50 border-border overflow-x-auto rounded-lg border p-3 font-mono text-xs break-all whitespace-pre-wrap">
          {text}
        </pre>
      )}
      {note && (
        <p role="status" className="text-xs text-amber-400">
          {note}
        </p>
      )}
      {outputText.includes('RESOLVED_IP_OUT_OF_SCOPE') && (
        <p className="text-xs text-amber-400">
          Tip: RESOLVED_IP_OUT_OF_SCOPE means the domain resolved to an IP not
          covered by an <code>ip</code> or <code>cidr</code> include rule in the
          active scope.
        </p>
      )}
    </>
  );
}
