import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  EXECUTION_FAILED_MESSAGE,
  UNAUDITED_FINISH_MESSAGE,
} from '@/lib/run-messages';
import { RunOutput } from '../run-output';

const storedFailure = (error: string): string =>
  JSON.stringify({
    output: {
      ok: false,
      summary: 'TCP 127.0.0.1:9 (127.0.0.1) unreachable (3ms)',
      data: { reachable: false, host: '127.0.0.1', port: 9 },
    },
    error,
    exitCode: 1,
  });

describe('RunOutput', () => {
  it('warns below the output of a run whose finish could not be audited', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={storedFailure(UNAUDITED_FINISH_MESSAGE)} />
    );

    const outputAt = html.indexOf('unreachable');
    const warningAt = html.indexOf('cannot be proven');
    // Both are there, and the warning follows the output it is about.
    expect(outputAt).toBeGreaterThan(-1);
    expect(warningAt).toBeGreaterThan(outputAt);
    // Announced, not only coloured.
    expect(html).toContain('role="status"');
    // The scope tip belongs to a different situation and stays out.
    expect(html).not.toContain('RESOLVED_IP_OUT_OF_SCOPE means');
  });

  it('says a run that threw has no output to review', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={storedFailure(EXECUTION_FAILED_MESSAGE)} />
    );

    expect(html).toContain('did not execute');
    expect(html).not.toContain('cannot be proven');
  });

  it('does not warn when a tool merely quotes the message', () => {
    const html = renderToStaticMarkup(
      <RunOutput
        outputText={JSON.stringify({
          ok: true,
          summary: `matched the wording: ${UNAUDITED_FINISH_MESSAGE}`,
        })}
      />
    );

    expect(html).toContain(UNAUDITED_FINISH_MESSAGE);
    expect(html).not.toContain('cannot be proven');
  });

  it('leaves an audited run without the warning', () => {
    const html = renderToStaticMarkup(
      <RunOutput outputText={JSON.stringify({ ok: true })} />
    );

    expect(html).toContain('ok');
    expect(html).not.toContain('cannot be proven');
    expect(html).not.toContain('role="status"');
  });

  it('explains a domain resolved outside the scope', () => {
    const html = renderToStaticMarkup(
      <RunOutput
        outputText={JSON.stringify({
          ok: false,
          error: 'RESOLVED_IP_OUT_OF_SCOPE',
          summary: 'example.test resolved to 10.0.0.7',
        })}
      />
    );

    expect(html).toContain('RESOLVED_IP_OUT_OF_SCOPE means');
    expect(html).not.toContain('cannot be proven');
  });
});
