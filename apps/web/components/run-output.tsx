import type { ReactNode } from 'react';
import {
  EXECUTION_FAILED_MESSAGE,
  UNAUDITED_FINISH_MESSAGE,
  storedRunError,
} from '@/lib/run-messages';

function formatRunOutput(outputText: string): string {
  try {
    return JSON.stringify(JSON.parse(outputText), null, 2);
  } catch {
    return outputText;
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
 */
export function RunOutput({ outputText }: { readonly outputText: string }) {
  const note = failureNote(storedRunError(outputText));

  return (
    <>
      <pre className="bg-muted/50 border-border overflow-x-auto rounded-lg border p-3 font-mono text-xs break-all whitespace-pre-wrap">
        {formatRunOutput(outputText)}
      </pre>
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
