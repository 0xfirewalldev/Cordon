import { UNAUDITED_FINISH_MESSAGE } from '@/lib/run-messages';

function formatRunOutput(outputText: string): string {
  try {
    return JSON.stringify(JSON.parse(outputText), null, 2);
  } catch {
    return outputText;
  }
}

/**
 * The output block of a run card, plus the notes that explain it: a finish the
 * audit log cannot account for, and a domain that resolved outside the scope.
 */
export function RunOutput({ outputText }: { readonly outputText: string }) {
  return (
    <>
      <pre className="bg-muted/50 border-border overflow-x-auto rounded-lg border p-3 font-mono text-xs break-all whitespace-pre-wrap">
        {formatRunOutput(outputText)}
      </pre>
      {outputText.includes(UNAUDITED_FINISH_MESSAGE) && (
        <p className="text-xs text-amber-400">
          Warning: this run finished, but the audit log has no record of it
          completing, so its result cannot be proven. The output above is what
          the tool produced; treat the run as unverified.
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
