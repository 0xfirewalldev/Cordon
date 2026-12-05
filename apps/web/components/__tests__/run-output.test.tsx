import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { UNAUDITED_FINISH_MESSAGE } from '@/lib/run-messages';
import { RunOutput } from '../run-output';

const unauditedRecord = JSON.stringify({
  output: {
    ok: false,
    summary: 'TCP 127.0.0.1:9 (127.0.0.1) unreachable (3ms)',
    data: { reachable: false, host: '127.0.0.1', port: 9 },
  },
  error: UNAUDITED_FINISH_MESSAGE,
});

describe('RunOutput', () => {
  it('warns below the output of a run whose finish could not be audited', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={unauditedRecord} />
    );

    const outputAt = html.indexOf('unreachable');
    const warningAt = html.indexOf('cannot be proven');
    // Both are there, and the warning follows the output it is about.
    expect(outputAt).toBeGreaterThan(-1);
    expect(warningAt).toBeGreaterThan(outputAt);
    // The scope tip belongs to a different situation and stays out.
    expect(html).not.toContain('RESOLVED_IP_OUT_OF_SCOPE means');
  });

  it('leaves an audited run without the warning', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={JSON.stringify({ ok: true })} />
    );

    expect(html).toContain('ok');
    expect(html).not.toContain('cannot be proven');
  });
});
